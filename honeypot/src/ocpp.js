'use strict';

const crypto = require('node:crypto');
const { WebSocketServer } = require('ws');
const { classifyText } = require('./classify');
const { normaliseIp } = require('./app');

// Decoy OCPP-J Central System (CSMS). Charge points connect over WebSocket and
// speak JSON arrays: [2, id, action, payload] (CALL), [3, id, payload]
// (CALLRESULT) and [4, id, code, description, details] (CALLERROR).
// The decoy answers the messages a real charge point would send, refuses
// everything else and records each frame. It never initiates calls itself.

const PATHS = [
  /^\/ocpp\/(?:1\.6\/|2\.0\.1\/)?([^/?#]{1,64})\/?$/i,
  /^\/steve\/websocket\/CentralSystemService\/([^/?#]{1,64})\/?$/i, // path used by the SteVe CSMS
];

const SUPPORTED_PROTOCOLS = ['ocpp1.6', 'ocpp2.0.1'];

// Messages that only a CSMS sends to a charge point. Receiving them *from* a
// client means someone is probing or impersonating the backend.
const CSMS_ONLY = {
  'ocpp1.6': new Set([
    'CancelReservation', 'ChangeAvailability', 'ChangeConfiguration', 'ClearCache', 'ClearChargingProfile',
    'GetCompositeSchedule', 'GetConfiguration', 'GetDiagnostics', 'GetLocalListVersion', 'RemoteStartTransaction',
    'RemoteStopTransaction', 'ReserveNow', 'Reset', 'SendLocalList', 'SetChargingProfile', 'TriggerMessage',
    'UnlockConnector', 'UpdateFirmware',
  ]),
  'ocpp2.0.1': new Set([
    'CancelReservation', 'CertificateSigned', 'ChangeAvailability', 'ClearCache', 'ClearChargingProfile',
    'ClearDisplayMessage', 'ClearVariableMonitoring', 'CostUpdated', 'CustomerInformation', 'DeleteCertificate',
    'GetBaseReport', 'GetChargingProfiles', 'GetCompositeSchedule', 'GetDisplayMessages', 'GetInstalledCertificateIds',
    'GetLocalListVersion', 'GetLog', 'GetMonitoringReport', 'GetReport', 'GetTransactionStatus', 'GetVariables',
    'InstallCertificate', 'PublishFirmware', 'RequestStartTransaction', 'RequestStopTransaction', 'ReserveNow',
    'Reset', 'SendLocalList', 'SetChargingProfile', 'SetDisplayMessage', 'SetMonitoringBase', 'SetMonitoringLevel',
    'SetNetworkProfile', 'SetVariableMonitoring', 'SetVariables', 'TriggerMessage', 'UnlockConnector',
    'UnpublishFirmware', 'UpdateFirmware',
  ]),
};

function now() {
  return new Date().toISOString();
}

// Responses to charge-point-initiated messages. Field length limits follow the
// OCPP 1.6 CiString types and are used to flag schema violations.
function handlers16(state, cfg) {
  return {
    BootNotification: (p, tags) => {
      if (String(p.chargePointVendor || '').length > 20 || String(p.chargePointModel || '').length > 20) {
        tags.push('ocpp-schema-violation');
      }
      return { status: 'Accepted', currentTime: now(), interval: cfg.heartbeatInterval };
    },
    Heartbeat: () => ({ currentTime: now() }),
    Authorize: (p, tags) => {
      if (String(p.idTag || '').length > 20) tags.push('ocpp-schema-violation');
      return { idTagInfo: { status: 'Accepted' } };
    },
    StartTransaction: (p, tags) => {
      if (String(p.idTag || '').length > 20) tags.push('ocpp-schema-violation');
      state.transactionId += 1;
      return { transactionId: state.transactionId, idTagInfo: { status: 'Accepted' } };
    },
    StopTransaction: () => ({ idTagInfo: { status: 'Accepted' } }),
    StatusNotification: () => ({}),
    MeterValues: () => ({}),
    DiagnosticsStatusNotification: () => ({}),
    FirmwareStatusNotification: () => ({}),
    DataTransfer: (p, tags) => {
      tags.push('ocpp-datatransfer');
      return { status: 'UnknownVendorId' };
    },
  };
}

function handlers201(state, cfg) {
  return {
    BootNotification: () => ({ currentTime: now(), interval: cfg.heartbeatInterval, status: 'Accepted' }),
    Heartbeat: () => ({ currentTime: now() }),
    Authorize: () => ({ idTokenInfo: { status: 'Accepted' } }),
    StatusNotification: () => ({}),
    TransactionEvent: () => ({}),
    MeterValues: () => ({}),
    NotifyReport: () => ({}),
    NotifyEvent: () => ({}),
    SecurityEventNotification: () => ({}),
    LogStatusNotification: () => ({}),
    FirmwareStatusNotification: () => ({}),
    DataTransfer: (p, tags) => {
      tags.push('ocpp-datatransfer');
      return { status: 'UnknownVendorId' };
    },
  };
}

function matchChargePoint(pathname) {
  for (const re of PATHS) {
    const m = re.exec(pathname);
    if (m) {
      try {
        return decodeURIComponent(m[1]);
      } catch {
        return m[1];
      }
    }
  }
  return null;
}

function parseBasicAuth(header) {
  if (!header || !/^Basic\s+/i.test(header)) return null;
  try {
    const decoded = Buffer.from(header.replace(/^Basic\s+/i, ''), 'base64').toString('utf8');
    const i = decoded.indexOf(':');
    return i === -1 ? { username: decoded, password: '' } : { username: decoded.slice(0, i), password: decoded.slice(i + 1) };
  } catch {
    return { username: '[undecodable]', password: '' };
  }
}

function attachOcpp(server, { config, logger, honeytokens }) {
  const cfg = config.ocpp;
  const perIp = new Map();
  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: cfg.maxPayloadBytes,
    perMessageDeflate: false,
    handleProtocols: (protocols) => SUPPORTED_PROTOCOLS.find((p) => protocols.has(p)) || false,
  });

  const ipOf = (req) => normaliseIp(config.trustProxy && req.headers['x-forwarded-for']
    ? String(req.headers['x-forwarded-for']).split(',')[0].trim()
    : req.socket.remoteAddress);

  const reject = (socket, status, text) => {
    if (socket.writable) socket.write(`HTTP/1.1 ${status} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
    socket.destroy();
  };

  server.on('upgrade', (req, socket, head) => {
    socket.on('error', () => {});
    const ip = ipOf(req);
    let pathname = '/';
    try {
      pathname = new URL(req.url, 'http://decoy.invalid').pathname;
    } catch {
      pathname = String(req.url || '/').slice(0, 512);
    }
    const base = {
      kind: 'ocpp',
      src_ip: ip,
      src_port: req.socket.remotePort,
      ocpp: { path: pathname, offered_protocols: req.headers['sec-websocket-protocol'] || null },
      headers: req.headers,
    };
    const cpId = matchChargePoint(pathname);
    if (!cpId) {
      logger.log({ ...base, event: 'upgrade-rejected', tags: ['ws-unknown-path'] });
      return reject(socket, 404, 'Not Found');
    }
    if (wss.clients.size >= cfg.maxConnections || (perIp.get(ip) || 0) >= cfg.maxPerIp) {
      logger.log({ ...base, event: 'upgrade-rejected', tags: ['ocpp-connection-limit'] });
      return reject(socket, 503, 'Service Unavailable');
    }
    return wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req, { ip, cpId, base }));
  });

  wss.on('connection', (ws, req, { ip, cpId, base }) => {
    perIp.set(ip, (perIp.get(ip) || 0) + 1);
    const conn = crypto.randomUUID();
    const protocol = ws.protocol || null;
    const version = protocol === 'ocpp2.0.1' ? 'ocpp2.0.1' : 'ocpp1.6';
    const state = { transactionId: crypto.randomInt(100, 900), messages: 0, opened: Date.now() };
    const handlers = version === 'ocpp2.0.1' ? handlers201(state, cfg) : handlers16(state, cfg);
    const auth = parseBasicAuth(req.headers.authorization);

    const connectTags = ['ocpp-connect'];
    if (!protocol) connectTags.push('ocpp-bad-subprotocol');
    if (auth) connectTags.push('ocpp-basic-auth');
    const authTokens = auth ? honeytokens.find(`${auth.username}\n${auth.password}`) : [];
    if (authTokens.length) connectTags.push('honeytoken-used');
    logger.log({
      ...base,
      event: 'connect',
      ocpp: { ...base.ocpp, conn, cp_id: cpId, protocol },
      auth: auth || undefined,
      honeytokens: authTokens.length ? authTokens : undefined,
      tags: connectTags,
    });

    // Per-connection rate limit (token bucket) and idle timeout.
    let tokens = cfg.maxMessagesPerSecond;
    let last = Date.now();
    let idle;
    const resetIdle = () => {
      clearTimeout(idle);
      idle = setTimeout(() => ws.close(1000, 'idle'), cfg.idleTimeoutMs);
      idle.unref();
    };
    resetIdle();

    const send = (frame) => {
      if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(frame));
    };
    const logFrame = (fields, tags) =>
      logger.log({
        kind: 'ocpp',
        src_ip: ip,
        event: 'message',
        ocpp: { conn, cp_id: cpId, protocol, ...fields },
        tags: [...new Set(tags)],
      });

    ws.on('message', (data, isBinary) => {
      resetIdle();
      state.messages += 1;
      const t = Date.now();
      tokens = Math.min(cfg.maxMessagesPerSecond, tokens + ((t - last) / 1000) * cfg.maxMessagesPerSecond);
      last = t;
      if (tokens < 1) {
        logFrame({ direction: 'in' }, ['ocpp-flood']);
        ws.close(1008, 'rate limit');
        return;
      }
      tokens -= 1;

      if (isBinary) {
        logFrame({ direction: 'in', binary_bytes: data.length }, ['ocpp-binary-frame']);
        return;
      }
      const raw = data.toString('utf8');
      let msg;
      try {
        msg = JSON.parse(raw);
      } catch {
        logFrame({ direction: 'in', raw }, ['ocpp-malformed', ...classifyText(raw)]);
        return;
      }
      if (!Array.isArray(msg) || ![2, 3, 4].includes(msg[0]) || typeof msg[1] !== 'string' || msg[1].length > 36) {
        logFrame({ direction: 'in', raw }, ['ocpp-malformed', ...classifyText(raw)]);
        if (Array.isArray(msg) && typeof msg[1] === 'string' && msg[1].length <= 36) {
          send([4, msg[1], 'FormationViolation', 'Malformed message', {}]);
        }
        return;
      }

      const [type, id] = msg;
      if (type !== 2) {
        // We never send calls, so any result or error is unsolicited.
        logFrame({ direction: 'in', message_type: type, unique_id: id, payload: msg[2] }, ['ocpp-unsolicited-response']);
        return;
      }

      const action = typeof msg[2] === 'string' ? msg[2].slice(0, 64) : '';
      const payload = msg[3] && typeof msg[3] === 'object' && !Array.isArray(msg[3]) ? msg[3] : {};
      const tags = ['ocpp-call', ...classifyText(JSON.stringify(payload))];
      const handler = Object.hasOwn(handlers, action) ? handlers[action] : null;
      let reply;
      if (handler) {
        reply = [3, id, handler(payload, tags)];
      } else if (CSMS_ONLY[version].has(action)) {
        tags.push('ocpp-csms-only-action');
        reply = [4, id, 'NotSupported', `${action} is not supported by this endpoint`, {}];
      } else {
        tags.push('ocpp-unknown-action');
        reply = [4, id, 'NotImplemented', 'Unknown action', {}];
      }
      const ht = honeytokens.find(JSON.stringify(payload));
      if (ht.length) tags.push('honeytoken-used');
      logFrame(
        { direction: 'in', message_type: 2, unique_id: id, action, payload, reply: reply[0] === 3 ? 'CALLRESULT' : reply[2] },
        tags,
      );
      send(reply);
    });

    ws.on('error', (err) => {
      logger.log({ kind: 'ocpp', src_ip: ip, event: 'error', ocpp: { conn, cp_id: cpId }, error: err.code || err.message, tags: ['ocpp-error'] });
    });

    ws.on('close', (code) => {
      clearTimeout(idle);
      const n = (perIp.get(ip) || 1) - 1;
      if (n <= 0) perIp.delete(ip);
      else perIp.set(ip, n);
      logger.log({
        kind: 'ocpp',
        src_ip: ip,
        event: 'disconnect',
        ocpp: { conn, cp_id: cpId, protocol, close_code: code, messages: state.messages, duration_s: Math.round((Date.now() - state.opened) / 1000) },
        tags: ['ocpp-disconnect'],
      });
    });
  });

  return wss;
}

module.exports = { attachOcpp, matchChargePoint, parseBasicAuth, CSMS_ONLY };
