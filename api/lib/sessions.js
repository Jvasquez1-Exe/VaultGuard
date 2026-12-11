'use strict';

// Sessions live in the API process's memory. Each one holds the user's vault key
// (derived at login), so the key is never written to the database or to disk.
const cfg = require('./config');
const { randomToken, sha256Hex } = require('./crypto');

const COOKIE = 'vg_sid';
const store = new Map();

function create(data, ttlMs) {
  const token = randomToken();
  store.set(sha256Hex(token), Object.assign({ expires: Date.now() + ttlMs }, data));
  return token;
}

function get(token) {
  if (!token) {
    return null;
  }
  const id = sha256Hex(token);
  const session = store.get(id);
  if (!session) {
    return null;
  }
  if (session.expires < Date.now()) {
    store.delete(id);
    return null;
  }
  return session;
}

function destroy(token) {
  if (token) {
    store.delete(sha256Hex(token));
  }
}

function readCookie(req) {
  const header = req.headers.cookie || '';
  for (const part of header.split(';')) {
    const pieces = part.trim().split('=');
    if (pieces[0] === COOKIE) {
      return pieces.slice(1).join('=');
    }
  }
  return null;
}

function setCookie(res, token, maxAgeMs) {
  let cookie = COOKIE + '=' + token + '; HttpOnly; SameSite=Strict; Path=/; Max-Age=' + Math.floor(maxAgeMs / 1000);
  if (cfg.cookieSecure) {
    cookie += '; Secure';
  }
  res.setHeader('Set-Cookie', cookie);
}

function clearCookie(res) {
  res.setHeader('Set-Cookie', COOKIE + '=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
}

// Express middleware: only a fully logged-in session (MFA finished) gets through.
function requireSession(req, res, next) {
  const token = readCookie(req);
  const session = get(token);
  if (!session || session.mfaPending) {
    res.status(401).json({ error: 'Not logged in' });
    return;
  }
  req.session = session;
  req.sessionToken = token;
  next();
}

setInterval(function () {
  const now = Date.now();
  for (const [id, session] of store) {
    if (session.expires < now) {
      store.delete(id);
    }
  }
}, 60 * 1000).unref();

module.exports = { create, get, destroy, readCookie, setCookie, clearCookie, requireSession };
