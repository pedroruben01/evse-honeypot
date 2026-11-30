'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { EventLogger, bounded } = require('../src/logger');

test('rotates by size and keeps a fixed number of files', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'evse-log-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const logger = new EventLogger({ dir, maxBytes: 64 * 1024, maxFiles: 2, eventsPerMinutePerIp: 1e6 });
  for (let i = 0; i < 2000; i += 1) logger.log({ kind: 'http', src_ip: '192.0.2.1', n: i, pad: 'x'.repeat(100) });
  logger.close();
  const files = fs.readdirSync(dir).sort();
  assert.deepEqual(files, ['honeypot.jsonl', 'honeypot.jsonl.1', 'honeypot.jsonl.2']);
  for (const f of files) assert.ok(fs.statSync(path.join(dir, f)).size <= 64 * 1024);
});

test('bounds nested attacker-controlled values', () => {
  const deep = { a: { b: { c: { d: { e: { f: { g: 'too deep' } } } } } } };
  const out = bounded({ deep, list: Array.from({ length: 80 }, (_, i) => i), long: 'z'.repeat(3000) });
  assert.equal(out.deep.a.b.c.d.e, '[depth limit]');
  assert.equal(out.list.length, 51);
  assert.ok(out.long.length < 2100);
});

test('summarises events dropped by the per-source budget', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'evse-log-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  let clock = 0;
  const logger = new EventLogger({ dir, eventsPerMinutePerIp: 2, now: () => clock });
  for (let i = 0; i < 5; i += 1) logger.log({ src_ip: '198.51.100.7' });
  clock = 61_000;
  logger.log({ src_ip: '198.51.100.7' });
  logger.close();
  const events = fs.readFileSync(path.join(dir, 'honeypot.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  const summary = events.find((e) => e.tags && e.tags.includes('rate-limited'));
  assert.equal(summary.suppressed, 3);
  assert.equal(events.length, 4);
});
