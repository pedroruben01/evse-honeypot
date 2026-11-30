'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createDashboard, validatePassword } = require('../src/server');
const { readLastEvents } = require('../src/events');

const PASSWORD = crypto.randomBytes(18).toString('base64url'); // generated per run
const auth = (user, pass) => ({ authorization: `Basic ${Buffer.from(`${user}:${pass}`).toString('base64')}` });

function fixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'evse-dash-'));
  const events = [];
  for (let i = 0; i < 300; i += 1) {
    events.push({
      ts: `2026-11-30T10:${String(Math.floor(i / 60)).padStart(2, '0')}:${String(i % 60).padStart(2, '0')}Z`,
      source: i % 2 ? 'snort' : 'sensor',
      severity: i % 3 ? 'low' : 'high',
      category: i % 3 ? 'recon' : 'sqli',
      src_ip: '203.0.113.5',
      summary: i === 299 ? '<img src=x onerror=alert(1)> çãé' : `event ${i}`,
    });
  }
  fs.writeFileSync(path.join(dir, 'events.jsonl'), `${events.map((e) => JSON.stringify(e)).join('\n')}\n`);
  fs.writeFileSync(path.join(dir, 'stats.json'), JSON.stringify({ total: 300, src_ip_counts: { '203.0.113.5': 300 } }));
  return dir;
}

async function serve(app) {
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  return { base: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((r) => server.close(r)) };
}

test('refuses to start with a weak or missing password', () => {
  assert.throws(() => validatePassword(undefined));
  assert.throws(() => validatePassword('short'));
  assert.throws(() => validatePassword('change-me'));
  assert.doesNotThrow(() => validatePassword(PASSWORD));
});

test('dashboard API', async (t) => {
  const dir = fixture();
  const s = await serve(createDashboard({ password: PASSWORD, dataDir: dir }));
  t.after(async () => {
    await s.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  await t.test('requires authentication and sets strict headers', async () => {
    const res = await fetch(`${s.base}/api/stats`);
    assert.equal(res.status, 401);
    assert.match(res.headers.get('www-authenticate'), /^Basic/);
    const wrong = await fetch(`${s.base}/api/stats`, { headers: auth('analyst', 'nope') });
    assert.equal(wrong.status, 401);
    const page = await fetch(`${s.base}/`, { headers: auth('analyst', PASSWORD) });
    assert.equal(page.status, 200);
    const csp = page.headers.get('content-security-policy');
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.equal(page.headers.get('cache-control'), 'no-store');
  });

  await t.test('returns stats without internal counters', async () => {
    const res = await fetch(`${s.base}/api/stats`, { headers: auth('analyst', PASSWORD) });
    const stats = await res.json();
    assert.equal(stats.total, 300);
    assert.equal(stats.src_ip_counts, undefined);
  });

  await t.test('returns newest events first, bounded and filtered', async () => {
    const res = await fetch(`${s.base}/api/events?limit=10000&severity=high`, { headers: auth('analyst', PASSWORD) });
    const events = await res.json();
    assert.equal(events.length, 100);
    assert.ok(events.every((e) => e.severity === 'high'));
    const all = await (await fetch(`${s.base}/api/events?limit=1`, { headers: auth('analyst', PASSWORD) })).json();
    assert.equal(all[0].summary, '<img src=x onerror=alert(1)> çãé'); // data, served as JSON
    const bogus = await fetch(`${s.base}/api/events?category=<script>`, { headers: auth('analyst', PASSWORD) });
    assert.equal((await bogus.json()).length, 100); // invalid filter is ignored
  });
});

test('locks out a client after repeated failed logins', async (t) => {
  const dir = fixture();
  const s = await serve(createDashboard({ password: PASSWORD, dataDir: dir }));
  t.after(async () => {
    await s.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  for (let i = 0; i < 10; i += 1) await fetch(`${s.base}/api/stats`, { headers: auth('analyst', `guess-${i}`) });
  const res = await fetch(`${s.base}/api/stats`, { headers: auth('analyst', PASSWORD) });
  assert.equal(res.status, 429);
});

test('reads the tail of large files across chunk boundaries', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'evse-tail-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'events.jsonl');
  const lines = [];
  for (let i = 0; i < 3000; i += 1) lines.push(JSON.stringify({ n: i, text: 'ação '.repeat(20) }));
  fs.writeFileSync(file, `${lines.join('\n')}\n`);
  const events = readLastEvents(file, { limit: 2500 });
  assert.equal(events.length, 2500);
  assert.equal(events[0].n, 2999);
  assert.equal(events[2499].n, 500);
  assert.ok(events.every((e) => e.text.startsWith('ação')));
});
