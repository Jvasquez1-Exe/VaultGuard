'use strict';

// Have I Been Pwned "Pwned Passwords" lookup using k-anonymity:
// only the first 5 characters of the password's SHA-1 hash leave this server.
const http = require('http');
const https = require('https');
const crypto = require('crypto');

function get(url) {
  return new Promise(function (resolve, reject) {
    const client = url.startsWith('https') ? https : http;
    const request = client.get(
      url,
      { headers: { 'Add-Padding': 'true', 'User-Agent': 'VaultGuard-IT340' }, timeout: 5000 },
      function (response) {
        if (response.statusCode !== 200) {
          response.resume();
          reject(new Error('Breach service returned ' + response.statusCode));
          return;
        }
        let body = '';
        response.setEncoding('utf8');
        response.on('data', function (chunk) {
          body += chunk;
        });
        response.on('end', function () {
          resolve(body);
        });
      }
    );
    request.on('timeout', function () {
      request.destroy(new Error('Breach service timed out'));
    });
    request.on('error', reject);
  });
}

function parseRange(body, suffix) {
  for (const line of body.split(/\r?\n/)) {
    const parts = line.split(':');
    if (parts[0] && parts[0].trim().toUpperCase() === suffix) {
      return parseInt(parts[1], 10) || 0;
    }
  }
  return 0;
}

// Returns how many times the password appears in known breaches (0 = not found).
async function pwnedCount(password, baseUrl, fetcher) {
  const sha1 = crypto.createHash('sha1').update(password, 'utf8').digest('hex').toUpperCase();
  const body = await (fetcher || get)(baseUrl + '/range/' + sha1.slice(0, 5));
  return parseRange(body, sha1.slice(5));
}

module.exports = { pwnedCount, parseRange };
