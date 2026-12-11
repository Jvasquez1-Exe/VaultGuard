'use strict';

// Time-based one-time passwords (RFC 6238) using only Node's built-in crypto.
const crypto = require('crypto');

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const STEP_SECONDS = 30;

function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(text) {
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const char of text.replace(/=+$/, '').toUpperCase()) {
    const index = ALPHABET.indexOf(char);
    if (index < 0) {
      throw new Error('Invalid base32 character');
    }
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function generateSecret() {
  return base32Encode(crypto.randomBytes(20));
}

function codeForStep(secretB32, step) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hmac = crypto.createHmac('sha1', base32Decode(secretB32)).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 15;
  const binary =
    ((hmac[offset] & 127) << 24) |
    (hmac[offset + 1] << 16) |
    (hmac[offset + 2] << 8) |
    hmac[offset + 3];
  return String(binary % 1000000).padStart(6, '0');
}

function currentStep(now) {
  return Math.floor((now === undefined ? Date.now() : now) / 1000 / STEP_SECONDS);
}

// Returns the matching time step, or null. Steps at or before lastStep are rejected
// so a code can't be used twice (replay protection). Allows 1 step of clock drift.
function verifyCode(secretB32, code, lastStep, now) {
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) {
    return null;
  }
  const step = currentStep(now);
  for (let offset = -1; offset <= 1; offset++) {
    const candidate = step + offset;
    if (candidate <= (lastStep || 0)) {
      continue;
    }
    const expected = Buffer.from(codeForStep(secretB32, candidate));
    if (crypto.timingSafeEqual(expected, Buffer.from(code))) {
      return candidate;
    }
  }
  return null;
}

module.exports = { generateSecret, codeForStep, currentStep, verifyCode, base32Encode, base32Decode };
