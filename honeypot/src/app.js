'use strict';

const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const helmet = require('helmet');
const { classifyHttp } = require('./classify');

const BODY_LIMIT = '32kb';
const ADMIN_TOKEN_TTL_MS = 60 * 60 * 1000;
const MAX_ADMIN_TOKENS = 1000;

function normaliseIp(ip) {
  if (!ip) return 'unknown';
  return ip.startsWith('::ffff:') ? ip.slice(7) : ip;
}

function isLoopback(ip) {
  return ip === '127.0.0.1' || ip === '::1';
}

function bodyAsText(body) {
  if (body === undefined || body === null) return '';
  if (typeof body === 'string') return body;
  try {
    return JSON.stringify(body);
  } catch {
    return '[unserialisable body]';
  }
}

function splitUrl(url) {
  const i = url.indexOf('?');
  return i === -1 ? [url, ''] : [url.slice(0, i), url.slice(i + 1)];
}

function createApp({ config, logger, honeytokens, decoy }) {
  const app = express();
  app.disable('x-powered-by');
  app.disable('etag');
  app.set('trust proxy', config.trustProxy);

  const clientIp = (req) => normaliseIp(config.trustProxy ? req.ip : req.socket.remoteAddress);

  // 1. Logging is registered first so that requests rejected by the body
  //    parsers (malformed or oversized bodies) are recorded as well.
  app.use((req, res, next) => {
    const started = process.hrtime.bigint();
    res.on('finish', () => {
      const ip = clientIp(req);
      const [pathname, query] = splitUrl(req.originalUrl || req.url);
      if (isLoopback(ip) && pathname === '/api/health') return; // container health checks
      const ua = req.get('user-agent') || '';
      const body = bodyAsText(req.body);
      const tags = new Set([...classifyHttp({ path: pathname, query, body, ua }), ...(res.locals.tags || [])]);
      const tokens = honeytokens.find(`${req.get('authorization') || ''}\n${query}\n${body}`);
      if (tokens.length) tags.add('honeytoken-used');
      logger.log({
        kind: 'http',
        src_ip: ip,
        src_port: req.socket.remotePort,
        http: {
          method: req.method,
          path: pathname,
          query,
          status: res.statusCode,
          ua,
          headers: req.headers,
          body,
          duration_ms: Number(process.hrtime.bigint() - started) / 1e6,
        },
        honeytokens: tokens.length ? tokens : undefined,
        tags: [...tags],
      });
    });
    next();
  });

  // 2. Look like an ordinary, slightly dated deployment.
  app.use((req, res, next) => {
    res.setHeader('Server', config.serverHeader);
    next();
  });
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          imgSrc: ["'self'", 'data:'],
          connectSrc: ["'self'"],
          frameAncestors: ["'none'"],
          upgradeInsecureRequests: null,
        },
      },
      strictTransportSecurity: false,
    }),
  );

  // 3. Bounded body parsing. Anything that is not JSON or a form is kept as
  //    text so that unusual payloads (XML, SOAP, raw bytes) are still logged.
  app.use(express.json({ limit: BODY_LIMIT, type: ['application/json', 'application/*+json'] }));
  app.use(express.urlencoded({ extended: false, limit: BODY_LIMIT }));
  app.use(express.text({ limit: BODY_LIMIT, type: () => true }));

  const tag = (res, ...tags) => {
    res.locals.tags = [...(res.locals.tags || []), ...tags];
  };

  // ---- Lures: files that scanners look for ---------------------------------
  const envLure = () =>
    [
      `APP_NAME="${config.brand}"`,
      'NODE_ENV=production',
      'DB_HOST=10.20.0.15',
      'DB_USER=csms_app',
      `DB_PASSWORD=${honeytokens.values.DB_PASSWORD}`,
      `JWT_SECRET=${honeytokens.values.JWT_SECRET}`,
      `OCPP_BASIC_AUTH_KEY=${honeytokens.values.OCPP_BASIC_AUTH_KEY}`,
      `ADMIN_API_TOKEN=${honeytokens.values.ADMIN_API_TOKEN}`,
      'MQTT_HOST=10.20.0.30',
      `MQTT_PASSWORD=${honeytokens.values.MQTT_PASSWORD}`,
      '',
    ].join('\n');

  for (const p of ['/.env', '/.env.local', '/.env.production', '/api/.env', '/backend/.env']) {
    app.get(p, (req, res) => {
      tag(res, 'lure-env');
      res.type('text/plain').send(envLure());
    });
  }
  app.get('/.git/config', (req, res) => {
    tag(res, 'lure-git');
    res
      .type('text/plain')
      .send(
        '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n' +
          '[remote "origin"]\n\turl = https://git.internal.example/csms/portal.git\n' +
          '\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch "main"]\n\tremote = origin\n\tmerge = refs/heads/main\n',
      );
  });
  app.get('/.git/HEAD', (req, res) => {
    tag(res, 'lure-git');
    res.type('text/plain').send('ref: refs/heads/main\n');
  });
  app.get('/server-status', (req, res) => res.status(403).type('text/plain').send('Forbidden\n'));

  // ---- Public API of the decoy charging platform ---------------------------
  const api = express.Router();

  api.get('/health', (req, res) => res.json({ status: 'ok', service: config.brand, version: decoy.brandVersion }));
  api.get('/stations', (req, res) => res.json(decoy.stations));
  api.get('/cars/makes', (req, res) => res.json(decoy.makes));
  api.get('/cars/models/:makeId', (req, res) => {
    if (!/^\d{1,6}$/.test(req.params.makeId)) return res.status(400).json({ error: 'Invalid make id' });
    return res.json(decoy.modelsFor(req.params.makeId));
  });
  api.get('/sessions/active', (req, res) =>
    res.json(
      decoy.activeSessions().map(({ id, license_plate, car_make, car_model, start_time, planned_duration, cost }) => ({
        id,
        license_plate,
        car_make,
        car_model,
        start_time,
        planned_duration,
        estimated_cost: cost,
      })),
    ),
  );
  api.post('/sessions/start', (req, res) => {
    const session = decoy.startSession(req.body && typeof req.body === 'object' ? req.body : {});
    if (!session) return res.status(400).json({ error: 'Missing or invalid fields' });
    tag(res, 'session-start');
    return res.json({ sessionId: session.id, start_time: session.start_time, estimatedCost: session.cost });
  });
  api.post('/sessions/stop', (req, res) => {
    const id = req.body && typeof req.body === 'object' ? req.body.sessionId : undefined;
    const session = decoy.stopSession(id);
    if (!session) return res.status(404).json({ error: 'Session not found' });
    return res.json({ duration_minutes: session.actual_duration ?? session.planned_duration, totalCost: session.cost });
  });

  // ---- Admin area -----------------------------------------------------------
  // Weak, well-known credentials can be accepted on purpose so that the
  // behaviour that follows a "successful" break-in can be observed. Every
  // admin endpoint only ever touches synthetic data.
  const adminTokens = new Map();
  const weak = new Set(config.weakCredentials);

  api.post('/admin/login', async (req, res) => {
    const { username, password } = req.body && typeof req.body === 'object' ? req.body : {};
    // Small random delay, like a real password hash check.
    await new Promise((resolve) => setTimeout(resolve, crypto.randomInt(80, 250)));
    if (config.acceptWeakCredentials && weak.has(`${username}:${password}`)) {
      if (adminTokens.size >= MAX_ADMIN_TOKENS) adminTokens.delete(adminTokens.keys().next().value);
      const token = crypto.randomBytes(24).toString('base64url');
      adminTokens.set(token, Date.now() + ADMIN_TOKEN_TTL_MS);
      tag(res, 'admin-login-success');
      return res.json({ token, expiresIn: 3600 });
    }
    tag(res, 'admin-login-failed');
    return res.status(401).json({ error: 'Invalid credentials' });
  });

  const requireAdmin = (req, res, next) => {
    const header = req.get('authorization') || '';
    const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
    const expires = adminTokens.get(token);
    if (!expires || expires < Date.now()) {
      if (expires) adminTokens.delete(token);
      tag(res, 'admin-unauthorized');
      return res.status(401).json({ error: 'Unauthorized' });
    }
    tag(res, 'admin-authenticated');
    return next();
  };

  api.get('/admin/sessions', requireAdmin, (req, res) => res.json(decoy.allSessions()));
  api.get('/admin/stats', requireAdmin, (req, res) => res.json(decoy.stats()));
  api.get('/admin/users', requireAdmin, (req, res) => {
    tag(res, 'admin-recon');
    res.json([
      { id: 1, username: 'admin', role: 'superadmin', last_login: new Date(Date.now() - 86_400_000).toISOString() },
      { id: 2, username: 'operator', role: 'operator', last_login: new Date(Date.now() - 3_600_000).toISOString() },
    ]);
  });
  api.get('/admin/export', requireAdmin, (req, res) => {
    tag(res, 'data-export');
    const rows = decoy
      .allSessions()
      .map((s) => [s.id, s.license_plate, s.car_make, s.car_model, s.start_time, s.cost].join(','));
    res.type('text/csv').send(`id,license_plate,make,model,start_time,cost\n${rows.join('\n')}\n`);
  });
  api.put('/admin/sessions/:id', requireAdmin, (req, res) => {
    tag(res, 'admin-modify');
    res.json({ message: 'Session updated' });
  });
  api.delete('/admin/sessions/:id', requireAdmin, (req, res) => {
    tag(res, 'admin-modify');
    res.json({ message: 'Session deleted' });
  });

  app.use('/api', api);

  // ---- Static decoy pages ---------------------------------------------------
  app.use(express.static(path.join(__dirname, '..', 'public'), { dotfiles: 'ignore', index: 'index.html', maxAge: '1h' }));
  app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, '..', 'public', 'admin.html')));

  // ---- Everything else -------------------------------------------------------
  app.use((req, res) => res.status(404).json({ error: 'Not found' }));

  // Errors never leak stack traces or internals.
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err && err.type === 'entity.parse.failed') {
      tag(res, 'malformed-body');
      return res.status(400).json({ error: 'Bad request' });
    }
    if (err && err.type === 'entity.too.large') {
      tag(res, 'oversized-body');
      return res.status(413).json({ error: 'Payload too large' });
    }
    if (err && (err.status === 400 || err.statusCode === 400)) {
      tag(res, 'bad-request');
      return res.status(400).json({ error: 'Bad request' });
    }
    tag(res, 'server-error');
    return res.status(500).json({ error: 'Internal error' });
  });

  return app;
}

module.exports = { createApp, normaliseIp };
