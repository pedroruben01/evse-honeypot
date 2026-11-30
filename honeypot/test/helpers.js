'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { loadConfig } = require('../src/config');
const { start } = require('../src/index');

async function startSensor(env = {}) {
  const logDir = fs.mkdtempSync(path.join(os.tmpdir(), 'evse-hp-'));
  const config = loadConfig({ HP_HOST: '127.0.0.1', HP_PORT: '0', HP_LOG_DIR: logDir, ...env });
  const sensor = await start(config);
  const base = `http://127.0.0.1:${sensor.port}`;
  const events = () =>
    fs
      .readFileSync(path.join(logDir, 'honeypot.jsonl'), 'utf8')
      .split('\n')
      .filter(Boolean)
      .map((line) => JSON.parse(line));
  const close = async () => {
    await sensor.stop();
    fs.rmSync(logDir, { recursive: true, force: true });
  };
  return { ...sensor, base, logDir, events, close };
}

// Waits until the 'finish' handler has written the event for a request.
function settle(ms = 30) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

module.exports = { startSensor, settle };
