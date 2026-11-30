'use strict';

// Every setting comes from the environment. Nothing secret is configured here:
// the only "credentials" are the deliberately weak decoy logins below.

const DEFAULT_WEAK_CREDENTIALS = [
  'admin:admin',
  'admin:admin123',
  'admin:password',
  'root:root',
  'operator:operator',
];

function bool(value, fallback) {
  if (value === undefined || value === '') return fallback;
  return /^(1|true|yes|on)$/i.test(String(value).trim());
}

function int(value, fallback, min, max) {
  const n = Number.parseInt(value, 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(Math.max(n, min), max);
}

function text(value, fallback, maxLength) {
  const v = value === undefined || value === '' ? fallback : String(value);
  return v.slice(0, maxLength);
}

function parseCredentials(value) {
  if (!value) return null;
  const pairs = String(value)
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.includes(':'))
    .slice(0, 50);
  return pairs.length ? pairs : null;
}

function loadConfig(env = process.env) {
  return {
    host: text(env.HP_HOST, '0.0.0.0', 64),
    port: int(env.HP_PORT, 8080, 0, 65535),
    sensorId: text(env.HP_SENSOR_ID, 'evse-hp-01', 64),
    logDir: text(env.HP_LOG_DIR, '/var/log/evse-honeypot', 512),
    logFile: 'honeypot.jsonl',
    logMaxBytes: int(env.HP_LOG_MAX_BYTES, 50 * 1024 * 1024, 64 * 1024, 10 * 1024 ** 3),
    logMaxFiles: int(env.HP_LOG_MAX_FILES, 5, 1, 100),
    eventsPerMinutePerIp: int(env.HP_EVENTS_PER_MIN_PER_IP, 120, 1, 100000),
    trustProxy: bool(env.HP_TRUST_PROXY, false),
    brand: text(env.DECOY_BRAND, 'EVSE Station Portal', 80),
    serverHeader: text(env.DECOY_SERVER_HEADER, 'nginx/1.18.0', 80),
    acceptWeakCredentials: bool(env.DECOY_ACCEPT_WEAK_CREDS, true),
    weakCredentials: parseCredentials(env.DECOY_WEAK_CREDENTIALS) || DEFAULT_WEAK_CREDENTIALS,
    ocpp: {
      maxConnections: int(env.OCPP_MAX_CONNECTIONS, 200, 1, 10000),
      maxPerIp: int(env.OCPP_MAX_PER_IP, 10, 1, 1000),
      idleTimeoutMs: int(env.OCPP_IDLE_TIMEOUT_S, 600, 5, 86400) * 1000,
      maxMessagesPerSecond: int(env.OCPP_MAX_MSG_PER_S, 20, 1, 1000),
      maxPayloadBytes: 64 * 1024,
      heartbeatInterval: int(env.OCPP_HEARTBEAT_INTERVAL_S, 300, 10, 86400),
    },
  };
}

module.exports = { loadConfig, DEFAULT_WEAK_CREDENTIALS };
