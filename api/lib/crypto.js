'use strict';

const crypto = require('crypto');
const cfg = require('./config');

// scrypt cost settings (memory use is about 16 MB per hash)
const N = 16384;
const R = 8;
const P = 1;

function scrypt(password, salt, length, options) {
  return new Promise(function (resolve, reject) {
    crypto.scrypt(password, salt, length, options, function (err, key) {
      if (err) {
        reject(err);
      } else {
        resolve(key);
      }
    });
  });
}

// Login password hash. Stored format: scrypt$N$r$p$salt$hash
async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = await scrypt(password, salt, 64, { N: N, r: R, p: P });
  return ['scrypt', N, R, P, salt.toString('base64'), hash.toString('base64')].join('$');
}

async function verifyPassword(password, stored) {
  const parts = String(stored).split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') {
    return false;
  }
  const salt = Buffer.from(parts[4], 'base64');
  const expected = Buffer.from(parts[5], 'base64');
  const actual = await scrypt(password, salt, expected.length, {
    N: Number(parts[1]),
    r: Number(parts[2]),
    p: Number(parts[3])
  });
  return crypto.timingSafeEqual(actual, expected);
}

// Vault key: derived from the password with a different salt than the login hash,
// so the stored login hash can never be used to unlock the vault.
async function deriveVaultKey(password, vaultSaltB64) {
  return scrypt(password, Buffer.from(vaultSaltB64, 'base64'), 32, { N: N, r: R, p: P });
}

// AES-256-GCM. Returns { iv, tag, ct } (all base64).
function encryptJson(key, value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
  return {
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ct: ct.toString('base64')
  };
}

function decryptJson(key, blob) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(blob.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(blob.tag, 'base64'));
  const plain = Buffer.concat([decipher.update(Buffer.from(blob.ct, 'base64')), decipher.final()]);
  return JSON.parse(plain.toString('utf8'));
}

// Server-side secrets (such as the MFA secret) are sealed with the app key from the environment.
function sealSecret(text) {
  return encryptJson(cfg.appKey, text);
}

function openSecret(blob) {
  return decryptJson(cfg.appKey, blob);
}

function randomToken() {
  return crypto.randomBytes(32).toString('base64url');
}

function sha256Hex(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}

module.exports = {
  hashPassword,
  verifyPassword,
  deriveVaultKey,
  encryptJson,
  decryptJson,
  sealSecret,
  openSecret,
  randomToken,
  sha256Hex
};
