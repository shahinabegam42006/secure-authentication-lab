'use strict';
// A small in-memory "too many failures" limiter, used twice: once per account (email) and once per IP address.
//
// How it works, per key:
//   - every attempt is counted as a failure up front (see app.js: it is taken back if the login succeeds);
//   - when the count reaches `max` inside the time window, the key is locked for `windowMs`;
//   - while it is locked, check() says "blocked" and tells how many seconds are left (for Retry-After);
//   - when the lock ends, the count starts again from zero.
// Time comes from the `now` function that createApp() receives, so tests can move the clock.
function createLimiter({ max, windowMs, now, maxKeys = 50000 }) {
  const entries = new Map(); // key -> { times: [timestamps], lockedUntil }

  // Remove keys whose failures are all old. Stops an attacker from filling memory with made-up emails.
  function sweep() {
    const t = now();
    for (const [key, e] of entries) {
      const stillLocked = e.lockedUntil > t;
      e.times = e.times.filter((time) => t - time < windowMs);
      if (!stillLocked && e.times.length === 0) entries.delete(key);
    }
  }

  return {
    // Returns { blocked: false } or { blocked: true, retryAfterSeconds }.
    check(key) {
      const e = entries.get(key);
      if (!e) return { blocked: false };
      const t = now();
      if (e.lockedUntil > t) {
        return { blocked: true, retryAfterSeconds: Math.max(1, Math.ceil((e.lockedUntil - t) / 1000)) };
      }
      if (e.lockedUntil) entries.delete(key); // the lock ended: start counting again
      return { blocked: false };
    },

    // Count one failure. Locks the key when it reaches `max`.
    fail(key) {
      if (entries.size >= maxKeys) sweep();
      const t = now();
      let e = entries.get(key);
      if (!e) {
        e = { times: [], lockedUntil: 0 };
        entries.set(key, e);
      }
      e.times = e.times.filter((time) => t - time < windowMs);
      e.times.push(t);
      if (e.times.length >= max) e.lockedUntil = t + windowMs;
    },

    // Take back the most recent failure (used when a login that was counted up front turned out to be correct).
    refund(key) {
      const e = entries.get(key);
      if (!e) return;
      e.times.pop();
      if (e.times.length < max) e.lockedUntil = 0;
      if (e.times.length === 0) entries.delete(key);
    },

    // Forget a key completely (a successful login clears that account's failures).
    reset(key) {
      entries.delete(key);
    },
  };
}

module.exports = { createLimiter };
