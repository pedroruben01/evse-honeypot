'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { startSensor, settle } = require('./helpers');

test('decoy HTTP platform', async (t) => {
  const s = await startSensor();
  t.after(() => s.close());

  await t.test('serves the public API with a fake banner and no framework header', async () => {
    const res = await fetch(`${s.base}/api/stations`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('server'), 'nginx/1.18.0');
    assert.equal(res.headers.get('x-powered-by'), null);
    const stations = await res.json();
    assert.ok(stations.length > 0);
  });

  await t.test('runs the charging flow on synthetic data', async () => {
    const start = await fetch(`${s.base}/api/sessions/start`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ customer_name: 'Ana', license_plate: 'AA-11-BB', car_make_id: 1, car_model_id: 1, minutes: 60 }),
    });
    assert.equal(start.status, 200);
    const { sessionId, estimatedCost } = await start.json();
    assert.equal(estimatedCost, 1.48);
    const stop = await fetch(`${s.base}/api/sessions/stop`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sessionId }),
    });
    assert.equal(stop.status, 200);
  });

  await t.test('logs and tags an SQL injection attempt', async () => {
    const res = await fetch(`${s.base}/api/cars/models/1%20UNION%20SELECT%20password%20FROM%20users`);
    assert.equal(res.status, 400);
    await settle();
    const event = s.events().find((e) => e.http && e.http.path.includes('UNION'));
    assert.ok(event, 'event was logged');
    assert.ok(event.tags.includes('sqli'));
    assert.equal(event.sensor, 'evse-hp-01');
    assert.match(event.ts, /^\d{4}-\d{2}-\d{2}T/);
  });

  await t.test('serves honeytokens in the .env lure and detects their reuse', async () => {
    const res = await fetch(`${s.base}/.env`);
    assert.equal(res.status, 200);
    const text = await res.text();
    assert.match(text, /DB_PASSWORD=/);
    const stolen = /JWT_SECRET=(\S+)/.exec(text)[1];
    assert.equal(stolen, s.honeytokens.values.JWT_SECRET);

    await fetch(`${s.base}/api/admin/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: stolen }),
    });
    await settle();
    const events = s.events();
    assert.ok(events.some((e) => e.http && e.http.path === '/.env' && e.tags.includes('lure-env')));
    const reuse = events.find((e) => e.tags && e.tags.includes('honeytoken-used'));
    assert.ok(reuse, 'honeytoken reuse was tagged');
    assert.deepEqual(reuse.honeytokens, ['JWT_SECRET']);
  });

  await t.test('lets weak credentials into a fake admin area', async () => {
    const denied = await fetch(`${s.base}/api/admin/sessions`);
    assert.equal(denied.status, 401);
    const login = await fetch(`${s.base}/api/admin/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'admin123' }),
    });
    assert.equal(login.status, 200);
    const { token } = await login.json();
    const exported = await fetch(`${s.base}/api/admin/export`, { headers: { authorization: `Bearer ${token}` } });
    assert.equal(exported.status, 200);
    assert.match(await exported.text(), /^id,license_plate/);
    await settle();
    const tags = s.events().flatMap((e) => e.tags || []);
    assert.ok(tags.includes('admin-login-success'));
    assert.ok(tags.includes('data-export'));
  });

  await t.test('rejects malformed and oversized bodies without leaking details', async () => {
    const bad = await fetch(`${s.base}/api/sessions/start`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{"broken": ',
    });
    assert.equal(bad.status, 400);
    assert.deepEqual(await bad.json(), { error: 'Bad request' });
    const big = await fetch(`${s.base}/api/sessions/start`, {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: 'A'.repeat(64 * 1024),
    });
    assert.equal(big.status, 413);
    await settle();
    const tags = s.events().flatMap((e) => e.tags || []);
    assert.ok(tags.includes('malformed-body'));
    assert.ok(tags.includes('oversized-body'));
  });

  await t.test('keeps attacker strings bounded in the log', async () => {
    await fetch(`${s.base}/x?${'a'.repeat(5000)}`, { headers: { 'user-agent': 'Mozilla/5.0' } });
    await settle();
    const event = s.events().find((e) => e.http && e.http.path === '/x');
    assert.ok(event.http.query.length < 2200);
    assert.match(event.http.query, /chars\]$/);
  });
});

test('rate limits the log per source address', async (t) => {
  const s = await startSensor({ HP_EVENTS_PER_MIN_PER_IP: '3' });
  t.after(() => s.close());
  for (let i = 0; i < 6; i += 1) await fetch(`${s.base}/probe-${i}`);
  await settle();
  const probes = s.events().filter((e) => e.http && e.http.path.startsWith('/probe-'));
  assert.equal(probes.length, 3);
});
