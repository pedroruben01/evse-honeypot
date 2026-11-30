'use strict';

const fs = require('node:fs');
const path = require('node:path');

// Everything an attacker sends ends up here, so every value is bounded before
// it is written: long strings are cut, objects lose keys past a limit and
// nesting stops at a fixed depth. JSON.stringify escapes control characters,
// which keeps one event on one line (no log injection).

const MAX_STRING = 2048;
const MAX_KEYS = 50;
const MAX_ITEMS = 50;
const MAX_DEPTH = 6;

function truncate(value, max = MAX_STRING) {
  if (typeof value !== 'string') return value;
  if (value.length <= max) return value;
  return `${value.slice(0, max)}…[+${value.length - max} chars]`;
}

function bounded(value, depth = 0) {
  if (value === null || value === undefined) return null;
  switch (typeof value) {
    case 'string':
      return truncate(value);
    case 'number':
      return Number.isFinite(value) ? value : String(value);
    case 'boolean':
      return value;
    case 'object':
      break;
    default:
      return truncate(String(value));
  }
  if (depth >= MAX_DEPTH) return '[depth limit]';
  if (Array.isArray(value)) {
    const items = value.slice(0, MAX_ITEMS).map((v) => bounded(v, depth + 1));
    if (value.length > MAX_ITEMS) items.push(`[+${value.length - MAX_ITEMS} items]`);
    return items;
  }
  const out = {};
  let count = 0;
  for (const [key, v] of Object.entries(value)) {
    if (count >= MAX_KEYS) {
      out['[truncated]'] = `${Object.keys(value).length - MAX_KEYS} more keys`;
      break;
    }
    if (v === undefined) continue;
    out[truncate(key, 128)] = bounded(v, depth + 1);
    count += 1;
  }
  return out;
}

class EventLogger {
  constructor({
    dir,
    file = 'honeypot.jsonl',
    maxBytes = 50 * 1024 * 1024,
    maxFiles = 5,
    sensorId = 'evse-hp-01',
    eventsPerMinutePerIp = 120,
    now = () => Date.now(),
  }) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o755 });
    this.path = path.join(dir, file);
    this.maxBytes = maxBytes;
    this.maxFiles = maxFiles;
    this.sensorId = sensorId;
    this.limit = eventsPerMinutePerIp;
    this.now = now;
    this.buckets = new Map();
    this.open();
    this.sweeper = setInterval(() => this.sweep(), 60_000);
    this.sweeper.unref();
  }

  open() {
    // Readable by the bridge container, which runs as a different user.
    this.fd = fs.openSync(this.path, 'a', 0o644);
    this.size = fs.fstatSync(this.fd).size;
  }

  // Returns true when the event was written, false when it was rate limited.
  log(event) {
    const ip = event.src_ip || 'unknown';
    if (!this.allow(ip)) return false;
    this.write({ ...bounded(event), ts: new Date(this.now()).toISOString(), sensor: this.sensorId });
    return true;
  }

  // Per-source budget so that one noisy client cannot fill the disk. Excess
  // events are counted and reported once per minute as a summary event.
  allow(ip) {
    const t = this.now();
    let bucket = this.buckets.get(ip);
    if (!bucket || t - bucket.windowStart >= 60_000) {
      if (bucket) this.reportSuppressed(ip, bucket);
      bucket = { windowStart: t, count: 0, suppressed: 0 };
      this.buckets.set(ip, bucket);
    }
    if (bucket.count < this.limit) {
      bucket.count += 1;
      return true;
    }
    bucket.suppressed += 1;
    return false;
  }

  reportSuppressed(ip, bucket) {
    if (bucket.suppressed === 0) return;
    this.write({
      kind: 'system',
      ts: new Date(this.now()).toISOString(),
      sensor: this.sensorId,
      src_ip: ip,
      message: 'rate limit: events suppressed',
      suppressed: bucket.suppressed,
      window_start: new Date(bucket.windowStart).toISOString(),
      tags: ['rate-limited'],
    });
  }

  sweep() {
    const t = this.now();
    for (const [ip, bucket] of this.buckets) {
      if (t - bucket.windowStart >= 60_000) {
        this.reportSuppressed(ip, bucket);
        this.buckets.delete(ip);
      }
    }
  }

  write(record) {
    if (this.fd === undefined) return; // closed during shutdown
    const line = `${JSON.stringify(record)}\n`;
    const bytes = Buffer.byteLength(line);
    if (this.size + bytes > this.maxBytes && this.size > 0) this.rotate();
    fs.writeSync(this.fd, line);
    this.size += bytes;
  }

  // logrotate-style: file -> file.1 -> file.2 ... keeps maxFiles rotated
  // files and deletes the oldest one.
  rotate() {
    fs.closeSync(this.fd);
    const oldest = `${this.path}.${this.maxFiles}`;
    if (fs.existsSync(oldest)) fs.rmSync(oldest);
    for (let i = this.maxFiles - 1; i >= 1; i -= 1) {
      const from = `${this.path}.${i}`;
      if (fs.existsSync(from)) fs.renameSync(from, `${this.path}.${i + 1}`);
    }
    fs.renameSync(this.path, `${this.path}.1`);
    this.open();
  }

  close() {
    clearInterval(this.sweeper);
    this.sweep();
    if (this.fd !== undefined) {
      fs.closeSync(this.fd);
      this.fd = undefined;
    }
  }
}

module.exports = { EventLogger, bounded, truncate };
