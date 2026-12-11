'use strict';

const express = require('express');
const crypto = require('crypto');
const cfg = require('../lib/config');
const sessions = require('../lib/sessions');
const { log, passwordFingerprint } = require('../lib/logger');
const { hashPassword, verifyPassword, deriveVaultKey, sealSecret, openSecret } = require('../lib/crypto');
const totp = require('../lib/totp');
const { isString, USERNAME, EMAIL } = require('../lib/validate');

const MAX_FAILED_LOGINS = 5;
const LOCK_MS = 15 * 60 * 1000;
const MFA_PENDING_MS = 5 * 60 * 1000;

module.exports = function authRoutes(db, authLimiter) {
  const router = express.Router();
  const dummyHash = hashPassword('not-a-real-password');

  function addEvent(userId, text) {
    return db.events.insertOne({ _id: crypto.randomUUID(), userId: userId, text: text, at: Date.now() });
  }

  function startSession(res, user, key, mfaPending) {
    const ttl = mfaPending ? MFA_PENDING_MS : cfg.sessionHours * 3600 * 1000;
    const token = sessions.create(
      { userId: user._id, username: user.username, key: key, mfaPending: mfaPending, mfaFailures: 0 },
      ttl
    );
    sessions.setCookie(res, token, ttl);
  }

  router.post('/register', authLimiter, async function (req, res) {
    const body = req.body || {};
    if (!isString(body.username) || !isString(body.email) || !isString(body.password)) {
      return res.status(400).json({ error: 'Username, email and password are required.' });
    }
    const username = body.username.trim().toLowerCase();
    const email = body.email.trim().toLowerCase();
    if (!USERNAME.test(username)) {
      return res.status(400).json({ error: 'Username must be 3 to 32 letters, numbers or underscores.' });
    }
    if (!EMAIL.test(email) || email.length > 254) {
      return res.status(400).json({ error: 'Enter a valid email address.' });
    }
    if (body.password.length < 12 || body.password.length > 128) {
      return res.status(400).json({ error: 'Password must be 12 to 128 characters.' });
    }

    const user = {
      _id: crypto.randomUUID(),
      username: username,
      email: email,
      passHash: await hashPassword(body.password),
      vaultSalt: crypto.randomBytes(16).toString('base64'),
      mfa: { enabled: false, secret: null, pendingSecret: null, lastStep: 0 },
      failedLogins: 0,
      lockedUntil: 0,
      createdAt: Date.now()
    };

    try {
      await db.users.insertOne(user);
    } catch (err) {
      if (err.code === 11000) {
        log('warn', 'register_duplicate', { username: username, ip: req.ip });
        return res.status(409).json({ error: 'That username or email is already in use.' });
      }
      throw err;
    }
    log('info', 'register', { userId: user._id, username: username, ip: req.ip });
    await addEvent(user._id, 'Account created');
    res.status(201).json({ ok: true });
  });

  router.post('/login', authLimiter, async function (req, res) {
    const body = req.body || {};
    if (!isString(body.username) || !isString(body.password) || body.password.length > 128) {
      return res.status(400).json({ error: 'Username and password are required.' });
    }
    const username = body.username.trim().toLowerCase();
    const user = await db.users.findOne({ username: username });
    const now = Date.now();

    if (user && user.lockedUntil > now) {
      log('warn', 'login_locked', { userId: user._id, username: username, ip: req.ip });
      return res.status(429).json({ error: 'Too many failed attempts. Try again in a few minutes.' });
    }

    // Always run one hash check so a missing user takes about as long as a wrong password.
    const ok = user ? await verifyPassword(body.password, user.passHash) : (await verifyPassword(body.password, await dummyHash), false);

    if (!ok) {
      if (user) {
        const failed = user.failedLogins + 1;
        await db.users.updateOne(
          { _id: user._id },
          { $set: { failedLogins: failed, lockedUntil: failed >= MAX_FAILED_LOGINS ? now + LOCK_MS : 0 } }
        );
        await addEvent(user._id, 'Failed login attempt');
      }
      log('warn', 'login_failed', {
        username: username,
        ip: req.ip,
        attemptHash: passwordFingerprint(body.password)
      });
      return res.status(401).json({ error: 'Invalid username or password.' });
    }

    await db.users.updateOne({ _id: user._id }, { $set: { failedLogins: 0, lockedUntil: 0 } });
    const key = await deriveVaultKey(body.password, user.vaultSalt);
    const mfaPending = Boolean(user.mfa && user.mfa.enabled);
    startSession(res, user, key, mfaPending);

    if (mfaPending) {
      log('info', 'login_password_ok_mfa_pending', { userId: user._id, ip: req.ip });
    } else {
      log('info', 'login_ok', { userId: user._id, ip: req.ip });
      await addEvent(user._id, 'Logged in');
    }
    res.json({ ok: true, mfaRequired: mfaPending });
  });

  router.post('/mfa', authLimiter, async function (req, res) {
    const token = sessions.readCookie(req);
    const session = sessions.get(token);
    if (!session || !session.mfaPending) {
      return res.status(401).json({ error: 'Log in with your password first.' });
    }
    const user = await db.users.findOne({ _id: session.userId });
    const step = user ? totp.verifyCode(openSecret(user.mfa.secret), (req.body || {}).code, user.mfa.lastStep) : null;

    if (step === null) {
      session.mfaFailures++;
      log('warn', 'mfa_failed', { userId: session.userId, ip: req.ip });
      if (session.mfaFailures >= 5) {
        sessions.destroy(token);
        sessions.clearCookie(res);
      }
      return res.status(401).json({ error: 'That code is not valid.' });
    }

    await db.users.updateOne({ _id: user._id }, { $set: { 'mfa': Object.assign({}, user.mfa, { lastStep: step }) } });
    session.mfaPending = false;
    session.expires = Date.now() + cfg.sessionHours * 3600 * 1000;
    sessions.setCookie(res, token, cfg.sessionHours * 3600 * 1000);
    log('info', 'login_ok_mfa', { userId: user._id, ip: req.ip });
    await addEvent(user._id, 'Logged in with two-factor code');
    res.json({ ok: true });
  });

  router.post('/logout', function (req, res) {
    const token = sessions.readCookie(req);
    const session = sessions.get(token);
    if (session) {
      log('info', 'logout', { userId: session.userId, ip: req.ip });
    }
    sessions.destroy(token);
    sessions.clearCookie(res);
    res.json({ ok: true });
  });

  router.get('/me', sessions.requireSession, async function (req, res) {
    const user = await db.users.findOne({ _id: req.session.userId });
    res.json({ username: req.session.username, mfaEnabled: Boolean(user && user.mfa.enabled) });
  });

  // Step 1 of enabling two-factor: create a secret the user adds to their authenticator app.
  router.post('/mfa/setup', sessions.requireSession, async function (req, res) {
    const user = await db.users.findOne({ _id: req.session.userId });
    if (user.mfa.enabled) {
      return res.status(409).json({ error: 'Two-factor login is already on.' });
    }
    const secret = totp.generateSecret();
    await db.users.updateOne(
      { _id: user._id },
      { $set: { mfa: Object.assign({}, user.mfa, { pendingSecret: sealSecret(secret) }) } }
    );
    const uri =
      'otpauth://totp/VaultGuard:' + encodeURIComponent(user.username) +
      '?secret=' + secret + '&issuer=VaultGuard';
    res.json({ secret: secret, uri: uri });
  });

  // Step 2: prove the app works by entering a current code, then turn it on.
  router.post('/mfa/enable', sessions.requireSession, async function (req, res) {
    const user = await db.users.findOne({ _id: req.session.userId });
    if (!user.mfa.pendingSecret) {
      return res.status(400).json({ error: 'Start the setup first.' });
    }
    const step = totp.verifyCode(openSecret(user.mfa.pendingSecret), (req.body || {}).code, 0);
    if (step === null) {
      return res.status(401).json({ error: 'That code is not valid.' });
    }
    await db.users.updateOne(
      { _id: user._id },
      { $set: { mfa: { enabled: true, secret: user.mfa.pendingSecret, pendingSecret: null, lastStep: step } } }
    );
    log('info', 'mfa_enabled', { userId: user._id, ip: req.ip });
    await addEvent(user._id, 'Two-factor login turned on');
    res.json({ ok: true });
  });

  return router;
};
