'use strict';
// Vidyanta auth lab - hardened version.
// createApp({ store, now, log }) is kept as the starter required: the tests pass a fake clock (now) and collect
// log entries (log). Use now() for every time check, never Date.now().
const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const { createStore } = require('./store');
const { hashPassword, verifyPassword } = require('./passwords');
const { createLimiter } = require('./limiter');
const {
  EMAIL_MAX, PASSWORD_MAX, loadCommonPasswords, normalizeEmail, checkEmail, checkPassword, checkName,
} = require('./validation');

// ---- Settings (one place to change them) ----
const MINUTE = 60 * 1000;
const LOCK_WINDOW_MS = 15 * MINUTE; // both limits look at the last 15 minutes and lock for 15 minutes
const MAX_FAILURES_PER_ACCOUNT = 5;
const MAX_FAILURES_PER_IP = 20;
const IDLE_TIMEOUT_MS = 30 * MINUTE; // session ends after 30 minutes without use
const ABSOLUTE_TIMEOUT_MS = 8 * 60 * MINUTE; // ...and always 8 hours after login
const BODY_LIMIT = '10kb';
const COOKIE_NAME = 'sid';
const COOKIE_OPTIONS = { httpOnly: true, secure: true, sameSite: 'strict', path: '/' };

// One message for every failed login, so attackers cannot tell "no such email" from "wrong password".
const LOGIN_FAILED = 'Invalid email or password.';

function parseCookies(header) {
  const cookies = Object.create(null);
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i <= 0) continue;
    const name = part.slice(0, i).trim();
    if (name in cookies) continue; // first one wins
    try {
      cookies[name] = decodeURIComponent(part.slice(i + 1).trim());
    } catch {
      // a badly encoded cookie is ignored instead of crashing the request
    }
  }
  return cookies;
}

function createApp(options = {}) {
  const store = options.store || createStore();
  const now = options.now || (() => Date.now()); // the tests pass a fake clock
  const log = options.log || ((entry) => console.log(JSON.stringify(entry)));
  const commonPasswords = loadCommonPasswords();

  // Security log entry: always has a time. Callers must never pass passwords, session IDs or request bodies.
  const logEvent = (event, fields) => log({ event, ts: new Date(now()).toISOString(), ...fields });

  const accountLimiter = createLimiter({ max: MAX_FAILURES_PER_ACCOUNT, windowMs: LOCK_WINDOW_MS, now });
  const ipLimiter = createLimiter({ max: MAX_FAILURES_PER_IP, windowMs: LOCK_WINDOW_MS, now });

  // When the email is unknown we still do the slow password check against this made-up hash,
  // so unknown emails and wrong passwords take about the same time.
  const dummyHash = hashPassword(crypto.randomBytes(16).toString('hex'));

  const app = express();
  app.locals.store = store;
  app.disable('x-powered-by');
  // "trust proxy" stays off on purpose: req.ip is the real connection address and X-Forwarded-For is ignored.
  // Behind a reverse proxy you must set it to the proxy's address, or all users share one IP.

  // ---- Headers for every answer ----
  app.use((req, res, next) => {
    res.set({
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
    });
    next();
  });
  // Account data must never be stored by browsers or proxies (S17). This also covers error answers.
  app.use('/api', (req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });

  // JSON only, small bodies only (S18, S19). The HTML-form parser from the starter is gone.
  app.use(express.json({ limit: BODY_LIMIT, type: 'application/json' }));
  app.use(express.static(path.join(__dirname, '..', 'public')));

  function requireJson(req, res, next) {
    if (!req.is('application/json')) {
      return res.status(415).json({ error: 'Send the request as application/json.' });
    }
    next();
  }

  // The parsed body, but only if it is a plain object. Anything else becomes {} and fails validation.
  function bodyOf(req) {
    const body = req.body;
    return body && typeof body === 'object' && !Array.isArray(body) ? body : {};
  }

  // ---- Sessions ----
  function purgeExpiredSessions() {
    const t = now();
    for (const [sid, s] of store.sessions) {
      if (t - s.createdAt > ABSOLUTE_TIMEOUT_MS || t - s.lastSeen > IDLE_TIMEOUT_MS) store.sessions.delete(sid);
    }
  }

  // Returns { sid, user } for a valid session, or null. Refreshes the idle timer when the session is used.
  function currentSession(req) {
    const sid = parseCookies(req.headers.cookie)[COOKIE_NAME];
    const session = typeof sid === 'string' ? store.sessions.get(sid) : undefined;
    if (!session) return null;
    const t = now();
    if (t - session.createdAt > ABSOLUTE_TIMEOUT_MS || t - session.lastSeen > IDLE_TIMEOUT_MS) {
      store.sessions.delete(sid); // expired: remove it on the server too
      return null;
    }
    const user = store.users.get(session.email);
    if (!user) {
      store.sessions.delete(sid);
      return null;
    }
    session.lastSeen = t;
    return { sid, user };
  }

  // Only these fields ever leave the server (S16).
  const publicUser = (u) => ({ id: u.id, email: u.email, name: u.name, createdAt: u.createdAt });

  // ---- Routes ----
  app.post('/api/register', requireJson, async (req, res) => {
    const body = bodyOf(req);
    const problem = checkEmail(body.email) || checkName(body.name) || checkPassword(body.password, commonPasswords);
    if (problem) return res.status(400).json({ error: problem });

    const email = normalizeEmail(body.email);
    // Trade-off (see SECURITY-NOTE.md): this answer reveals that an email is registered.
    if (store.users.has(email)) {
      return res.status(409).json({ error: 'An account with this email already exists.' });
    }
    const passwordHash = await hashPassword(body.password);
    // Check again: another request may have registered the same email while we were hashing.
    if (store.users.has(email)) {
      return res.status(409).json({ error: 'An account with this email already exists.' });
    }
    const user = {
      id: crypto.randomUUID(),
      email,
      name: typeof body.name === 'string' ? body.name.trim() : '',
      passwordHash,
      createdAt: new Date(now()).toISOString(),
    };
    store.users.set(email, user);
    logEvent('register', { email, ip: req.ip });
    res.status(201).json({ id: user.id, email: user.email, name: user.name });
  });

  app.post('/api/login', requireJson, async (req, res) => {
    const { email, password } = bodyOf(req);
    // Type and size checks first: objects like {"$ne": null} must never reach the lookup (S05).
    if (typeof email !== 'string' || typeof password !== 'string' || !email || !password
        || email.length > EMAIL_MAX || password.length > PASSWORD_MAX) {
      return res.status(400).json({ error: 'Email and password must be text of a sensible length.' });
    }
    const key = normalizeEmail(email);
    const ip = req.ip;

    // 1. Are we locked? Unknown emails are limited exactly like real ones (S07-S09).
    const ipState = ipLimiter.check(ip);
    const accountState = accountLimiter.check(key);
    if (ipState.blocked || accountState.blocked) {
      const retryAfter = ipState.blocked ? ipState.retryAfterSeconds : accountState.retryAfterSeconds;
      logEvent('login_blocked', { email: key, ip, reason: ipState.blocked ? 'ip_limit' : 'account_limit' });
      res.set('Retry-After', String(retryAfter));
      return res.status(429).json({ error: 'Too many attempts. Try again later.' });
    }

    // 2. Count this attempt as a failure BEFORE the slow password check. If many requests arrive at the same moment,
    //    each one is counted straight away, so nobody gets extra guesses. A correct login takes its count back below.
    ipLimiter.fail(ip);
    accountLimiter.fail(key);

    // 3. Check the password. Unknown emails use the dummy hash so the timing is similar.
    const user = store.users.get(key);
    const passwordOk = await verifyPassword(password, user ? user.passwordHash : await dummyHash);
    if (!user || !passwordOk) {
      logEvent('login_failure', { email: key, ip });
      return res.status(401).json({ error: LOGIN_FAILED });
    }

    // 4. Success: clear this account's failures and take back this attempt's IP failure.
    accountLimiter.reset(key);
    ipLimiter.refund(ip);

    // 5. New session ID every time. An ID sent by the browser is never reused (S12); the old session is deleted.
    const oldSid = parseCookies(req.headers.cookie)[COOKIE_NAME];
    if (oldSid) store.sessions.delete(oldSid);
    purgeExpiredSessions();
    const sid = crypto.randomBytes(32).toString('base64url'); // 256 random bits, built from no user data (S11)
    const t = now();
    store.sessions.set(sid, { email: user.email, createdAt: t, lastSeen: t });
    res.cookie(COOKIE_NAME, sid, { ...COOKIE_OPTIONS, maxAge: ABSOLUTE_TIMEOUT_MS });

    logEvent('login_success', { email: user.email, ip });
    res.json({ id: user.id, email: user.email, name: user.name });
  });

  app.get('/api/me', (req, res) => {
    const found = currentSession(req);
    if (!found) return res.status(401).json({ error: 'Please log in.' });
    res.json(publicUser(found.user));
  });

  // Logout is POST only (a GET could be triggered by an image tag on another site) and ends the session on the server.
  app.post('/api/logout', (req, res) => {
    const sid = parseCookies(req.headers.cookie)[COOKIE_NAME];
    const session = typeof sid === 'string' ? store.sessions.get(sid) : undefined;
    if (session) {
      store.sessions.delete(sid);
      logEvent('logout', { email: session.email, ip: req.ip });
    }
    res.clearCookie(COOKIE_NAME, COOKIE_OPTIONS);
    res.status(204).end();
  });

  // Any other method on these routes: 405 instead of a confusing 404.
  const methodNotAllowed = (allowed) => (req, res) => {
    res.set('Allow', allowed).status(405).json({ error: 'Method not allowed.' });
  };
  app.all('/api/register', methodNotAllowed('POST'));
  app.all('/api/login', methodNotAllowed('POST'));
  app.all('/api/logout', methodNotAllowed('POST'));
  app.all('/api/me', methodNotAllowed('GET'));

  app.use((req, res) => res.status(404).json({ error: 'Not found.' }));

  // ---- Errors: short answers, never a stack trace or file path (S20) ----
  const CLIENT_ERRORS = {
    'entity.parse.failed': [400, 'Invalid JSON.'],
    'entity.too.large': [413, 'Request body is too large.'],
  };
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    const known = CLIENT_ERRORS[err && err.type];
    if (known) return res.status(known[0]).json({ error: known[1] });
    if (err && err.status >= 400 && err.status < 500) return res.status(err.status).json({ error: 'Bad request.' });
    // Unexpected problem: keep details in the server log (name only, never the request) and answer briefly.
    logEvent('server_error', { error: err && err.name });
    res.status(500).json({ error: 'Something went wrong.' });
  });

  return app;
}

module.exports = { createApp, parseCookies };
