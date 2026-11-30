'use strict';

const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const helmet = require('helmet');
const { readLastEvents, readStats } = require('./events');

const PLACEHOLDERS = new Set(['change-me', 'changeme', 'password', 'admin', 'analyst']);
const SEVERITIES = new Set(['info', 'low', 'medium', 'high']);
const SOURCES = new Set(['sensor', 'snort']);

function digest(value) {
  return crypto.createHash('sha256').update(String(value)).digest();
}

function validatePassword(password) {
  if (!password || password.length < 12 || PLACEHOLDERS.has(password.toLowerCase())) {
    throw new Error('DASHBOARD_PASSWORD must be set to at least 12 characters (try: openssl rand -base64 24)');
  }
}

// Fixed-window counter per key, bounded in size.
function windowCounter({ windowMs, max }) {
  const hits = new Map();
  return {
    hit(key, now = Date.now()) {
      let entry = hits.get(key);
      if (!entry || now - entry.start >= windowMs) {
        entry = { start: now, count: 0 };
        hits.set(key, entry);
        if (hits.size > 10_000) hits.delete(hits.keys().next().value);
      }
      entry.count += 1;
      return entry.count;
    },
    over(key, now = Date.now()) {
      const entry = hits.get(key);
      return Boolean(entry && now - entry.start < windowMs && entry.count >= max);
    },
    max,
  };
}

function createDashboard({ user = 'analyst', password, dataDir = '/data/events' }) {
  validatePassword(password);
  const expectedUser = digest(user);
  const expectedPassword = digest(password);
  const requests = windowCounter({ windowMs: 60_000, max: 300 });
  const failures = windowCounter({ windowMs: 15 * 60_000, max: 10 });
  const eventsFile = path.join(dataDir, 'events.jsonl');
  const statsFile = path.join(dataDir, 'stats.json');

  const app = express();
  app.disable('x-powered-by');
  app.disable('etag');
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          imgSrc: ["'self'"],
          connectSrc: ["'self'"],
          formAction: ["'none'"],
          frameAncestors: ["'none'"],
          upgradeInsecureRequests: null,
        },
      },
      strictTransportSecurity: false,
      referrerPolicy: { policy: 'no-referrer' },
    }),
  );

  app.get('/healthz', (req, res) => res.json({ ok: true }));

  app.use((req, res, next) => {
    const ip = req.socket.remoteAddress || 'unknown';
    if (requests.hit(ip) > requests.max) return res.status(429).json({ error: 'Too many requests' });
    if (failures.over(ip)) return res.status(429).json({ error: 'Too many failed logins, try again later' });
    const header = req.get('authorization') || '';
    let ok = false;
    if (header.startsWith('Basic ')) {
      const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
      const i = decoded.indexOf(':');
      if (i > 0) {
        const userOk = crypto.timingSafeEqual(digest(decoded.slice(0, i)), expectedUser);
        const passOk = crypto.timingSafeEqual(digest(decoded.slice(i + 1)), expectedPassword);
        ok = userOk && passOk;
      }
    }
    if (!ok) {
      if (header) failures.hit(ip);
      res.set('WWW-Authenticate', 'Basic realm="evse-honeypot", charset="UTF-8"');
      return res.status(401).json({ error: 'Authentication required' });
    }
    res.set('Cache-Control', 'no-store');
    return next();
  });

  app.use(express.static(path.join(__dirname, '..', 'public'), { dotfiles: 'deny', index: 'index.html' }));

  app.get('/api/stats', (req, res) => res.json(readStats(statsFile) || { total: 0 }));

  app.get('/api/events', (req, res) => {
    const limit = Math.min(Math.max(Number.parseInt(req.query.limit, 10) || 100, 1), 500);
    const severity = SEVERITIES.has(req.query.severity) ? req.query.severity : null;
    const source = SOURCES.has(req.query.source) ? req.query.source : null;
    const category = typeof req.query.category === 'string' && /^[a-z0-9-]{1,40}$/.test(req.query.category) ? req.query.category : null;
    const filter = (e) =>
      (!severity || e.severity === severity) && (!source || e.source === source) && (!category || e.category === category);
    const events = readLastEvents(eventsFile, { limit, filter });
    // The bridge writes in processing order; show them in event-time order.
    events.sort((a, b) => String(b.ts || '').localeCompare(String(a.ts || '')));
    res.json(events);
  });

  app.use((req, res) => res.status(404).json({ error: 'Not found' }));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => res.status(500).json({ error: 'Internal error' }));
  return app;
}

if (require.main === module) {
  const port = Number.parseInt(process.env.DASHBOARD_PORT || '8081', 10);
  const host = process.env.DASHBOARD_HOST || '0.0.0.0';
  let app;
  try {
    app = createDashboard({
      user: process.env.DASHBOARD_USER || 'analyst',
      password: process.env.DASHBOARD_PASSWORD,
      dataDir: process.env.DASHBOARD_DATA_DIR || '/data/events',
    });
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    process.exit(1);
  }
  const server = app.listen(port, host, () => process.stdout.write(`dashboard listening on ${host}:${port}\n`));
  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;
  const stop = () => server.close(() => process.exit(0));
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

module.exports = { createDashboard, validatePassword };
