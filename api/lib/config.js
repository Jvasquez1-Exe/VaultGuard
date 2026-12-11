'use strict';

const path = require('path');

function fail(message) {
  console.error('Config error: ' + message);
  process.exit(1);
}

const appSecretHex = process.env.APP_SECRET || '';
if (!/^[0-9a-fA-F]{64}$/.test(appSecretHex)) {
  fail('APP_SECRET must be 64 hex characters (32 bytes).');
}
const appKey = Buffer.from(appSecretHex, 'hex');

module.exports = {
  port: Number(process.env.PORT || 3000),
  host: process.env.HOST || '0.0.0.0',
  dbDriver: process.env.DB_DRIVER || 'mongo',
  mongoUrl: process.env.MONGO_URL || 'mongodb://127.0.0.1:27017/vaultguard',
  appKey: appKey,
  logSalt: process.env.LOG_SALT || appSecretHex,
  logDir: process.env.LOG_DIR || path.join(__dirname, '..', 'logs'),
  sessionHours: Number(process.env.SESSION_HOURS || 8),
  cookieSecure: process.env.COOKIE_SECURE === 'true',
  trustProxy: process.env.TRUST_PROXY || '',
  hibpBase: process.env.HIBP_BASE || 'https://api.pwnedpasswords.com',
  authRateMax: Number(process.env.AUTH_RATE_MAX || 30)
};
