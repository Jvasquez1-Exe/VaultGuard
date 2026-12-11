'use strict';

// Custom application log: one JSON object per line.
// Raw passwords are never logged. For failed logins we log a keyed hash (fingerprint)
// of the attempted password so repeated guesses can be spotted without exposing them.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const cfg = require('./config');

fs.mkdirSync(cfg.logDir, { recursive: true });
const logFile = path.join(cfg.logDir, 'app.log');

function clean(fields) {
  const out = {};
  for (const key of Object.keys(fields)) {
    if (/pass|secret|token|key/i.test(key) && key !== 'attemptHash') {
      continue;
    }
    out[key] = fields[key];
  }
  return out;
}

function log(level, event, fields) {
  const line = JSON.stringify(
    Object.assign({ ts: new Date().toISOString(), level: level, event: event }, clean(fields || {}))
  );
  fs.appendFile(logFile, line + '\n', function () {});
  if (process.env.LOG_STDOUT !== 'false') {
    console.log(line);
  }
}

function passwordFingerprint(password) {
  return crypto.createHmac('sha256', cfg.logSalt).update(String(password)).digest('hex').slice(0, 16);
}

module.exports = { log, passwordFingerprint, logFile };
