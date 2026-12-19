'use strict';
// Server-side input checks. The browser's checks are only a convenience: anyone can send requests without the page.
const fs = require('node:fs');
const path = require('node:path');

const EMAIL_MAX = 254;
const PASSWORD_MIN = 12;
const PASSWORD_MAX = 128;
const NAME_MAX = 100;
// Simple on purpose: something@domain.tld with no spaces. The real proof an email works is sending a message to it.
const EMAIL_PATTERN = /^[^\s@]+@[^\s@.]+(\.[^\s@.]+)+$/;

// Load the common-password list once. Lines starting with # are comments. Compared in lower case.
function loadCommonPasswords(file = path.join(__dirname, '..', 'data', 'common-passwords.txt')) {
  const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
  return new Set(lines.map((l) => l.trim().toLowerCase()).filter((l) => l && !l.startsWith('#')));
}

// Lower-case and trim, so Asha.Rao@Example.com and asha.rao@example.com are the same account.
function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

// Each function returns an error message (string) or null when the value is fine.
function checkEmail(email) {
  if (typeof email !== 'string') return 'Email must be text.';
  const value = email.trim();
  if (value.length === 0) return 'Email is required.';
  if (value.length > EMAIL_MAX) return `Email must be at most ${EMAIL_MAX} characters.`;
  if (!EMAIL_PATTERN.test(value)) return 'Email format is not valid.';
  return null;
}

function checkPassword(password, commonPasswords) {
  if (typeof password !== 'string') return 'Password must be text.';
  if (password.length < PASSWORD_MIN) return `Password must be at least ${PASSWORD_MIN} characters.`;
  if (password.length > PASSWORD_MAX) return `Password must be at most ${PASSWORD_MAX} characters.`;
  if (commonPasswords.has(password.toLowerCase())) return 'That password is too common. Choose another one.';
  return null;
}

function checkName(name) {
  if (name === undefined || name === null) return null; // optional
  if (typeof name !== 'string') return 'Name must be text.';
  if (name.trim().length > NAME_MAX) return `Name must be at most ${NAME_MAX} characters.`;
  return null;
}

module.exports = {
  EMAIL_MAX, PASSWORD_MAX, loadCommonPasswords, normalizeEmail, checkEmail, checkPassword, checkName,
};
