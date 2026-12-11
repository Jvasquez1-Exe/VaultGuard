'use strict';

// Every value from the request body must be a plain string before it reaches the database.
// This blocks NoSQL injection such as { "username": { "$ne": "" } }.
function isString(value) {
  return typeof value === 'string';
}

const USERNAME = /^[a-z0-9_]{3,32}$/;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const ID = /^[0-9a-f-]{36}$/;

function strengthScore(password) {
  let score = 0;
  if (password.length >= 8) {
    score++;
  }
  if (password.length >= 12) {
    score++;
  }
  if (/[a-z]/.test(password) && /[A-Z]/.test(password) && /\d/.test(password)) {
    score++;
  }
  if (/[^A-Za-z0-9]/.test(password)) {
    score++;
  }
  return score;
}

// Returns an error message, or null if the item is valid.
function checkItem(body) {
  if (!body || !isString(body.site) || !isString(body.username) || !isString(body.password)) {
    return 'Site, username and password must be text.';
  }
  if (body.site.trim().length < 1 || body.site.length > 100) {
    return 'Site must be 1 to 100 characters.';
  }
  if (body.username.length > 100) {
    return 'Username must be 100 characters or fewer.';
  }
  if (body.password.length < 1 || body.password.length > 256) {
    return 'Password must be 1 to 256 characters.';
  }
  return null;
}

module.exports = { isString, USERNAME, EMAIL, ID, strengthScore, checkItem };
