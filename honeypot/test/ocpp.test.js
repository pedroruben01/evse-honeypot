'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const WebSocket = require('ws');
const { startSensor, settle } = require('./helpers');
const { matchChargePoint, parseBasicAuth } = require('../src/ocpp');

function connect(url, protocols, options = {}) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, protocols, options);
    ws.once('open', () => resolve(ws));
    ws.once('error', reject);
    ws.once('unexpected-response', (req, res) => reject(new Error(`HTTP ${res.statusCode}`)));
  });
}

function call(ws, frame) {
  return new Promise((resolve) => {
    ws.once('message', (data) => resolve(JSON.parse(data.toString())));
    ws.send(JSON.stringify(frame));
  });
}

test('path and auth helpers', () => {
  assert.equal(matchChargePoint('/ocpp/CP-001'), 'CP-001');
  assert.equal(matchChargePoint('/ocpp/1.6/CP-002/'), 'CP-002');
  assert.equal(matchChargePoint('/steve/websocket/CentralSystemService/CP-003'), 'CP-003');
  assert.equal(matchChargePoint('/admin'), null);
  assert.deepEqual(parseBasicAuth(`Basic ${Buffer.from('CP-001:not-a-real-key').toString('base64')}`), {
    username: 'CP-001',
    password: 'not-a-real-key',
  });
});

test('decoy OCPP-J central system', async (t) => {
  const s = await startSensor();
  t.after(() => s.close());
  const wsBase = `ws://127.0.0.1:${s.port}`;

  await t.test('accepts a BootNotification over OCPP 1.6', async () => {
    const ws = await connect(`${wsBase}/ocpp/CP-001`, ['ocpp1.6']);
    assert.equal(ws.protocol, 'ocpp1.6');
    const reply = await call(ws, [2, 'm1', 'BootNotification', { chargePointVendor: 'Acme', chargePointModel: 'AC7' }]);
    assert.equal(reply[0], 3);
    assert.equal(reply[1], 'm1');
    assert.equal(reply[2].status, 'Accepted');
    const hb = await call(ws, [2, 'm2', 'Heartbeat', {}]);
    assert.ok(hb[2].currentTime);
    ws.close();
  });

  await t.test('refuses backend-only actions and flags them', async () => {
    const ws = await connect(`${wsBase}/ocpp/CP-002`, ['ocpp1.6']);
    const reply = await call(ws, [2, 'x1', 'RemoteStartTransaction', { idTag: 'ABC' }]);
    assert.deepEqual(reply.slice(0, 3), [4, 'x1', 'NotSupported']);
    const unknown = await call(ws, [2, 'x2', 'Pwn', {}]);
    assert.deepEqual(unknown.slice(0, 3), [4, 'x2', 'NotImplemented']);
    ws.close();
    await settle(50);
    const tags = s.events().flatMap((e) => e.tags || []);
    assert.ok(tags.includes('ocpp-csms-only-action'));
    assert.ok(tags.includes('ocpp-unknown-action'));
  });

  await t.test('flags injection payloads, malformed frames and stolen keys', async () => {
    const key = s.honeytokens.values.OCPP_BASIC_AUTH_KEY;
    const auth = `Basic ${Buffer.from(`CP-003:${key}`).toString('base64')}`;
    const ws = await connect(`${wsBase}/ocpp/CP-003`, ['ocpp1.6'], { headers: { authorization: auth } });
    const reply = await call(ws, [2, 'a1', 'Authorize', { idTag: "' OR '1'='1" }]);
    assert.equal(reply[0], 3);
    ws.send('this is not json');
    await settle(50);
    ws.close();
    await settle(50);
    const events = s.events().filter((e) => e.kind === 'ocpp' && e.ocpp && e.ocpp.cp_id === 'CP-003');
    const tags = events.flatMap((e) => e.tags || []);
    assert.ok(tags.includes('honeytoken-used'));
    assert.ok(tags.includes('ocpp-basic-auth'));
    assert.ok(tags.includes('sqli'));
    assert.ok(tags.includes('ocpp-malformed'));
    assert.ok(tags.includes('ocpp-disconnect'));
  });

  await t.test('records clients that offer no OCPP subprotocol', async () => {
    const ws = await connect(`${wsBase}/ocpp/CP-004`);
    ws.close();
    await settle(50);
    const connectEvent = s.events().find((e) => e.ocpp && e.ocpp.cp_id === 'CP-004' && e.event === 'connect');
    assert.ok(connectEvent.tags.includes('ocpp-bad-subprotocol'));
  });

  await t.test('rejects upgrades on unknown paths', async () => {
    await assert.rejects(connect(`${wsBase}/not-ocpp`, ['ocpp1.6']), /404/);
    await settle(50);
    assert.ok(s.events().some((e) => e.tags && e.tags.includes('ws-unknown-path')));
  });
});

test('limits concurrent OCPP connections per source', async (t) => {
  const s = await startSensor({ OCPP_MAX_PER_IP: '1' });
  t.after(() => s.close());
  const first = await connect(`ws://127.0.0.1:${s.port}/ocpp/CP-A`, ['ocpp1.6']);
  await assert.rejects(connect(`ws://127.0.0.1:${s.port}/ocpp/CP-B`, ['ocpp1.6']), /503/);
  first.close();
});
