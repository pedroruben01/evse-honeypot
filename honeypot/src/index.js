'use strict';

const http = require('node:http');
const { loadConfig } = require('./config');
const { EventLogger } = require('./logger');
const { createApp } = require('./app');
const { attachOcpp } = require('./ocpp');
const { createDecoy, loadHoneytokens } = require('./decoy');

function start(config = loadConfig()) {
  const logger = new EventLogger({
    dir: config.logDir,
    file: config.logFile,
    maxBytes: config.logMaxBytes,
    maxFiles: config.logMaxFiles,
    sensorId: config.sensorId,
    eventsPerMinutePerIp: config.eventsPerMinutePerIp,
  });
  const honeytokens = loadHoneytokens(config.logDir);
  const decoy = createDecoy();
  const app = createApp({ config, logger, honeytokens, decoy });

  const server = http.createServer(
    {
      headersTimeout: 10_000,
      requestTimeout: 30_000,
      keepAliveTimeout: 5_000,
      maxHeaderSize: 16 * 1024,
    },
    app,
  );
  server.maxHeadersCount = 100;
  server.on('clientError', (err, socket) => {
    logger.log({
      kind: 'http',
      src_ip: socket.remoteAddress ? socket.remoteAddress.replace(/^::ffff:/, '') : 'unknown',
      event: 'client-error',
      error: err.code || 'unknown',
      tags: ['malformed-http'],
    });
    if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    else socket.destroy();
  });
  const wss = attachOcpp(server, { config, logger, honeytokens });

  return new Promise((resolve) => {
    server.listen(config.port, config.host, () => {
      const { port } = server.address();
      logger.log({ kind: 'system', src_ip: 'local', event: 'sensor-start', port, tags: ['sensor-start'] });
      const stop = () =>
        new Promise((done) => {
          for (const client of wss.clients) client.terminate();
          server.close(() => {
            // Let pending WebSocket close handlers write their last events.
            setTimeout(() => {
              logger.log({ kind: 'system', src_ip: 'local', event: 'sensor-stop', tags: ['sensor-stop'] });
              logger.close();
              done();
            }, 50);
          });
          server.closeAllConnections();
        });
      resolve({ server, port, stop, logger, honeytokens });
    });
  });
}

if (require.main === module) {
  start().then(({ port, stop }) => {
    process.stdout.write(`evse-honeypot sensor listening on port ${port}\n`);
    const shutdown = () => stop().then(() => process.exit(0));
    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);
  });
}

module.exports = { start };
