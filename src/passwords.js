'use strict';
// Password hashing with scrypt (built into Node, no extra package needed).
//
// Stored format:  scrypt$N$r$p$salt(base64)$hash(base64)
// The cost settings are stored next to the hash, so they can be raised later
// without breaking passwords that were hashed with the old settings.
const crypto = require('node:crypto');
const { promisify } = require('node:util');

const scrypt = promisify(crypto.scrypt);

// The lab's quick setting. A real service should use stronger settings: check the current OWASP Password Storage Cheat Sheet.
const PARAMS = { N: 16384, r: 8, p: 1 };
const SALT_BYTES = 16; // a fresh random salt for every password
const KEY_BYTES = 64;

// scrypt needs about 128 * N * r bytes of memory. Give it some headroom above Node's 32 MB default limit.
function memoryLimit(N, r) {
  return 128 * N * r * 2;
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(SALT_BYTES);
  const { N, r, p } = PARAMS;
  const hash = await scrypt(password, salt, KEY_BYTES, { N, r, p, maxmem: memoryLimit(N, r) });
  return ['scrypt', N, r, p, salt.toString('base64'), hash.toString('base64')].join('$');
}

// Returns true/false and never throws on a damaged stored value (it just returns false).
async function verifyPassword(password, stored) {
  try {
    const [scheme, n, r, p, saltB64, hashB64] = String(stored).split('$');
    if (scheme !== 'scrypt') return false;
    const N = Number(n);
    const R = Number(r);
    const P = Number(p);
    const salt = Buffer.from(saltB64, 'base64');
    const expected = Buffer.from(hashB64, 'base64');
    const actual = await scrypt(password, salt, expected.length, { N, r: R, p: P, maxmem: memoryLimit(N, R) });
    // Constant-time comparison: it does not leak how many bytes matched.
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

module.exports = { hashPassword, verifyPassword };
