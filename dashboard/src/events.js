'use strict';

const fs = require('node:fs');

const CHUNK = 64 * 1024;
const MAX_SCAN_BYTES = 8 * 1024 * 1024;

// Reads the newest events from a JSON lines file without loading the whole
// file: walks backwards in chunks until enough matching events are found or
// MAX_SCAN_BYTES were scanned. Lines are split on raw bytes, so a chunk
// boundary inside a multi-byte character cannot corrupt an event.
// Returns newest first.
function readLastEvents(file, { limit = 100, filter = () => true } = {}) {
  let fd;
  try {
    fd = fs.openSync(file, 'r');
  } catch (err) {
    if (err.code === 'ENOENT') return [];
    throw err;
  }
  try {
    const { size } = fs.fstatSync(fd);
    const results = [];
    let position = size;
    let carry = Buffer.alloc(0);
    let scanned = 0;
    while (position > 0 && results.length < limit && scanned < MAX_SCAN_BYTES) {
      const length = Math.min(CHUNK, position);
      position -= length;
      const chunk = Buffer.alloc(length);
      fs.readSync(fd, chunk, 0, length, position);
      scanned += length;
      const data = Buffer.concat([chunk, carry]);
      let start = 0;
      if (position > 0) {
        // The bytes before the first newline may belong to a line that
        // starts in the previous chunk: keep them for the next round.
        const newline = data.indexOf(0x0a);
        if (newline === -1) {
          carry = data;
          continue;
        }
        carry = data.subarray(0, newline);
        start = newline + 1;
      } else {
        carry = Buffer.alloc(0);
      }
      const lines = data.subarray(start).toString('utf8').split('\n');
      for (let i = lines.length - 1; i >= 0 && results.length < limit; i -= 1) {
        const line = lines[i].trim();
        if (!line) continue;
        let event;
        try {
          event = JSON.parse(line);
        } catch {
          continue;
        }
        if (event && typeof event === 'object' && filter(event)) results.push(event);
      }
    }
    return results;
  } finally {
    fs.closeSync(fd);
  }
}

function readStats(file) {
  try {
    const stats = JSON.parse(fs.readFileSync(file, 'utf8'));
    delete stats.src_ip_counts; // internal and potentially large
    return stats;
  } catch {
    return null;
  }
}

module.exports = { readLastEvents, readStats };
