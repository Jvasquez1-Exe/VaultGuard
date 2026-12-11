'use strict';

const os = require('os');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

process.env.DB_DRIVER = 'memory';
process.env.APP_SECRET = crypto.randomBytes(32).toString('hex');
process.env.LOG_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-logs-'));
process.env.LOG_STDOUT = 'false';
process.env.AUTH_RATE_MAX = '500';

const test = require('node:test');
const assert = require('node:assert');
const { createApp } = require('../server');
const totp = require('../lib/totp');
const { parseRange } = require('../lib/hibp');
const { logFile } = require('../lib/logger');

const STRONG = 'Sup3r!SecretPass99';

function sha1Parts(password) {
  const hex = crypto.createHash('sha1').update(password).digest('hex').toUpperCase();
  return { prefix: hex.slice(0, 5), suffix: hex.slice(5) };
}

// Fake breach service: only STRONG is "breached".
async function fakeFetcher(url) {
  const parts = sha1Parts(STRONG);
  if (url.endsWith('/range/' + parts.prefix)) {
    return parts.suffix + ':42\r\n0000000000000000000000000000000000A:0\r\n';
  }
  return '0000000000000000000000000000000000B:3\r\n';
}

function makeClient(base) {
  let cookie = '';
  return async function call(method, url, body, headers) {
    const h = Object.assign({ 'X-VG': '1' }, headers || {});
    if (body !== undefined) {
      h['Content-Type'] = 'application/json';
    }
    if (cookie) {
      h.Cookie = cookie;
    }
    const res = await fetch(base + url, {
      method: method,
      headers: h,
      body: body === undefined ? undefined : JSON.stringify(body)
    });
    const set = res.headers.get('set-cookie');
    if (set) {
      cookie = set.split(';')[0].endsWith('=') ? '' : set.split(';')[0];
    }
    let json = {};
    try {
      json = await res.json();
    } catch (e) {}
    return { status: res.status, body: json };
  };
}

test('VaultGuard API', async function (t) {
  const created = await createApp({ fetcher: fakeFetcher });
  const server = created.app.listen(0, '127.0.0.1');
  await new Promise(function (r) { server.once('listening', r); });
  const base = 'http://127.0.0.1:' + server.address().port;
  const alice = makeClient(base);
  const bob = makeClient(base);
  let itemId;

  t.after(function () { server.close(); });

  await t.test('TOTP matches the RFC 6238 test vector', function () {
    const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
    assert.strictEqual(totp.codeForStep(secret, 1), '287082');
  });

  await t.test('breach range parser', function () {
    assert.strictEqual(parseRange('ABC:5\r\nDEF:0\r\n', 'ABC'), 5);
    assert.strictEqual(parseRange('ABC:5\r\nDEF:0\r\n', 'DEF'), 0);
    assert.strictEqual(parseRange('ABC:5\r\n', 'ZZZ'), 0);
  });

  await t.test('health and CSRF header', async function () {
    assert.strictEqual((await alice('GET', '/api/health')).status, 200);
    const res = await fetch(base + '/api/auth/logout', { method: 'POST' });
    assert.strictEqual(res.status, 403);
  });

  await t.test('register validation and NoSQL injection attempts', async function () {
    assert.strictEqual((await alice('POST', '/api/auth/register', { username: 'alice', email: 'a@x.com', password: 'short' })).status, 400);
    assert.strictEqual((await alice('POST', '/api/auth/register', { username: { $ne: '' }, email: 'a@x.com', password: STRONG })).status, 400);
    assert.strictEqual((await alice('POST', '/api/auth/register', { username: 'Bad Name!', email: 'a@x.com', password: STRONG })).status, 400);
  });

  await t.test('register, duplicate, and login', async function () {
    assert.strictEqual((await alice('POST', '/api/auth/register', { username: 'Alice', email: 'a@x.com', password: STRONG })).status, 201);
    assert.strictEqual((await alice('POST', '/api/auth/register', { username: 'alice', email: 'other@x.com', password: STRONG })).status, 409);
    assert.strictEqual((await bob('POST', '/api/auth/register', { username: 'bob', email: 'b@x.com', password: 'Another!Passw0rd1' })).status, 201);

    assert.strictEqual((await alice('POST', '/api/auth/login', { username: 'alice', password: 'wrong-password-123' })).status, 401);
    assert.strictEqual((await alice('POST', '/api/auth/login', { username: { $ne: '' }, password: STRONG })).status, 400);
    assert.strictEqual((await alice('POST', '/api/auth/login', { username: 'alice', password: { $ne: '' } })).status, 400);
    const ok = await alice('POST', '/api/auth/login', { username: 'alice', password: STRONG });
    assert.strictEqual(ok.status, 200);
    assert.strictEqual(ok.body.mfaRequired, false);
    assert.strictEqual((await bob('POST', '/api/auth/login', { username: 'bob', password: 'Another!Passw0rd1' })).status, 200);
  });

  await t.test('passwords are hashed and the vault is encrypted at rest', async function () {
    const user = await created.db.users.findOne({ username: 'alice' });
    assert.ok(user.passHash.startsWith('scrypt$'));
    assert.ok(!user.passHash.includes(STRONG));

    const add = await alice('POST', '/api/vault', { site: 'bank.example.com', username: 'alice_b', password: STRONG });
    assert.strictEqual(add.status, 201);
    itemId = add.body.id;
    const stored = await created.db.items.findOne({ _id: itemId });
    assert.ok(!JSON.stringify(stored).includes(STRONG));
    assert.ok(!JSON.stringify(stored).includes('bank.example.com'));
  });

  await t.test('list, search, and reveal', async function () {
    await alice('POST', '/api/vault', { site: 'shop.example.com', username: 'alice', password: 'password' });
    const list = await alice('GET', '/api/vault');
    assert.strictEqual(list.body.items.length, 2);
    assert.ok(!JSON.stringify(list.body).includes(STRONG));
    assert.strictEqual(list.body.items.find(function (i) { return i.site === 'shop.example.com'; }).status, 'weak');
    assert.strictEqual((await alice('GET', '/api/vault?q=BANK')).body.items.length, 1);
    assert.strictEqual((await alice('GET', '/api/vault/' + itemId)).body.password, STRONG);
  });

  await t.test('users cannot see each other\'s items, and logged-out requests are rejected', async function () {
    assert.strictEqual((await bob('GET', '/api/vault/' + itemId)).status, 404);
    assert.strictEqual((await bob('GET', '/api/vault')).body.items.length, 0);
    const anon = makeClient(base);
    assert.strictEqual((await anon('GET', '/api/vault')).status, 401);
  });

  await t.test('breach check marks the item as breached', async function () {
    const res = await alice('POST', '/api/vault/' + itemId + '/breach-check');
    assert.strictEqual(res.body.count, 42);
    const list = await alice('GET', '/api/vault');
    assert.strictEqual(list.body.items.find(function (i) { return i.id === itemId; }).status, 'breached');
  });

  await t.test('two-factor login with replay protection', async function () {
    const setup = await alice('POST', '/api/auth/mfa/setup');
    assert.strictEqual(setup.status, 200);
    const step = totp.currentStep();
    const bad = await alice('POST', '/api/auth/mfa/enable', { code: '000000' });
    assert.strictEqual(bad.status, 401);
    const enable = await alice('POST', '/api/auth/mfa/enable', { code: totp.codeForStep(setup.body.secret, step) });
    assert.strictEqual(enable.status, 200);
    await alice('POST', '/api/auth/logout');

    const login = await alice('POST', '/api/auth/login', { username: 'alice', password: STRONG });
    assert.strictEqual(login.body.mfaRequired, true);
    assert.strictEqual((await alice('GET', '/api/vault')).status, 401);
    assert.strictEqual((await alice('POST', '/api/auth/mfa', { code: totp.codeForStep(setup.body.secret, step) })).status, 401);
    assert.strictEqual((await alice('POST', '/api/auth/mfa', { code: totp.codeForStep(setup.body.secret, step + 1) })).status, 200);
    assert.strictEqual((await alice('GET', '/api/vault')).status, 200);
  });

  await t.test('account locks after repeated failures', async function () {
    const carol = makeClient(base);
    await carol('POST', '/api/auth/register', { username: 'carol', email: 'c@x.com', password: 'Carol!Passw0rd12' });
    for (let i = 0; i < 5; i++) {
      assert.strictEqual((await carol('POST', '/api/auth/login', { username: 'carol', password: 'nope-nope-nope-1' })).status, 401);
    }
    assert.strictEqual((await carol('POST', '/api/auth/login', { username: 'carol', password: 'Carol!Passw0rd12' })).status, 429);
  });

  await t.test('log file records events but never raw passwords', async function () {
    await new Promise(function (r) { setTimeout(r, 200); });
    const text = fs.readFileSync(logFile, 'utf8');
    assert.ok(text.includes('"event":"login_failed"'));
    assert.ok(text.includes('attemptHash'));
    assert.ok(text.includes('"event":"login_ok_mfa"'));
    assert.ok(!text.includes('wrong-password-123'));
    assert.ok(!text.includes(STRONG));
    assert.ok(!text.includes('nope-nope-nope-1'));
  });
});
