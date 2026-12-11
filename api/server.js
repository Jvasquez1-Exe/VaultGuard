'use strict';

const express = require('express');
const cfg = require('./lib/config');
const { connect } = require('./lib/db');
const { limiter } = require('./lib/ratelimit');
const { log } = require('./lib/logger');
const authRoutes = require('./routes/auth');
const vaultRoutes = require('./routes/vault');

async function createApp(options) {
  const opts = options || {};
  const db = await connect();
  const app = express();

  app.disable('x-powered-by');
  if (cfg.trustProxy) {
    app.set('trust proxy', cfg.trustProxy);
  }

  app.use(function (req, res, next) {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store');
    next();
  });
  app.use(express.json({ limit: '10kb' }));

  // Request log (method, path, status, time). Query strings and bodies are not logged.
  app.use(function (req, res, next) {
    const start = Date.now();
    res.on('finish', function () {
      log('info', 'request', {
        method: req.method,
        path: req.path,
        status: res.statusCode,
        ms: Date.now() - start,
        ip: req.ip
      });
    });
    next();
  });

  // CSRF defence: changing requests must carry a custom header. Browsers will not add it
  // to cross-site requests, and the session cookie is SameSite=Strict as well.
  app.use('/api', function (req, res, next) {
    if (req.method !== 'GET' && req.get('x-vg') !== '1') {
      return res.status(403).json({ error: 'Forbidden' });
    }
    next();
  });

  const authLimiter = limiter({ windowMs: 15 * 60 * 1000, max: cfg.authRateMax });
  app.get('/api/health', function (req, res) {
    res.json({ ok: true });
  });
  app.use('/api/auth', authRoutes(db, authLimiter));
  app.use('/api', vaultRoutes(db, opts.fetcher));

  app.use('/api', function (req, res) {
    res.status(404).json({ error: 'Not found' });
  });

  app.use(function (err, req, res, next) {
    if (err.type === 'entity.parse.failed' || err.type === 'entity.too.large') {
      return res.status(400).json({ error: 'Bad request' });
    }
    log('error', 'server_error', { path: req.path, message: err.message });
    res.status(500).json({ error: 'Something went wrong.' });
  });

  return { app: app, db: db };
}

async function start() {
  const created = await createApp();
  created.app.listen(cfg.port, cfg.host, function () {
    log('info', 'api_started', { port: cfg.port, db: cfg.dbDriver });
  });
}

if (require.main === module) {
  start().catch(function (err) {
    console.error('Failed to start:', err.message);
    process.exit(1);
  });
}

module.exports = { createApp };
