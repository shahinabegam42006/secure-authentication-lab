'use strict';
// My own tests for valid login, brute-force controls and invalid sessions (optional portfolio upgrade).
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp, register, login, sessionCookie, USER } = require('./helpers');

async function withApp(t) {
  const app = await startApp();
  t.after(() => app.close());
  return app;
}

test('example: a made-up session cookie is refused', async (t) => {
  const app = await startApp();
  t.after(() => app.close());
  await register(app);
  const res = await app.request('/api/me', { cookie: 'sid=made-up-value-the-server-never-issued-000000' });
  assert.equal(res.status, 401);
});

// ---- valid login ----
test('valid login: the same email in capitals (ASHA.RAO@EXAMPLE.COM) logs in to the same account', async (t) => {
  const app = await withApp(t);
  await register(app);
  const { res, sid } = await login(app, 'ASHA.RAO@EXAMPLE.COM');
  assert.equal(res.status, 200);
  const me = await app.request('/api/me', { cookie: sid.header });
  assert.equal(me.data.email, USER.email);
});

test('valid login: registering the same email in capitals is refused as a duplicate', async (t) => {
  const app = await withApp(t);
  await register(app);
  const res = await register(app, { ...USER, email: 'ASHA.RAO@example.com' });
  assert.equal(res.status, 409);
  assert.equal(app.store.users.size, 1);
});

// ---- brute force ----
test('brute force: locking one account does not lock a different account', async (t) => {
  const app = await withApp(t);
  await register(app);
  const other = { email: 'other.person@example.com', name: 'Other Person', password: 'orchid-planet-quiet-91' };
  await register(app, other);
  for (let i = 0; i < 5; i++) await login(app, USER.email, `wrong-password-${i}`);
  assert.equal((await login(app)).res.status, 429, 'the first account should be locked');
  assert.equal((await login(app, other.email, other.password)).res.status, 200, 'the other account should still work');
});

test('brute force: the failure count starts again after the lock ends', async (t) => {
  const app = await withApp(t);
  await register(app);
  for (let i = 0; i < 5; i++) await login(app, USER.email, `wrong-password-${i}`);
  assert.equal((await login(app)).res.status, 429);
  app.advance(16);
  // One new failure after the lock must be an ordinary 401, not an instant new lock.
  assert.equal((await login(app, USER.email, 'wrong-again-password')).res.status, 401);
  assert.equal((await login(app)).res.status, 200);
});

test('brute force: attempts sent at the same moment cannot get more than 5 guesses', async (t) => {
  const app = await withApp(t);
  await register(app);
  const results = await Promise.all(
    Array.from({ length: 12 }, (_, i) => login(app, USER.email, `parallel-guess-${i}-x`)),
  );
  const statuses = results.map((r) => r.res.status);
  assert.equal(statuses.filter((s) => s === 401).length, 5, `statuses: ${statuses}`);
  assert.equal(statuses.filter((s) => s === 429).length, 7, `statuses: ${statuses}`);
});

test('brute force: a successful login clears that account\'s failure count', async (t) => {
  const app = await withApp(t);
  await register(app);
  for (let i = 0; i < 4; i++) await login(app, USER.email, `wrong-password-${i}`);
  assert.equal((await login(app)).res.status, 200);
  for (let i = 0; i < 4; i++) assert.equal((await login(app, USER.email, `again-wrong-${i}`)).res.status, 401);
});

test('brute force: the 429 answer has no hint about whether the account exists', async (t) => {
  const app = await withApp(t);
  await register(app);
  const run = async (email) => {
    let last;
    for (let i = 0; i < 6; i++) last = await login(app, email, `guess-${i}-password`);
    return last.res;
  };
  const real = await run(USER.email);
  const fake = await run('nobody.here@example.com');
  assert.equal(real.status, 429);
  assert.equal(real.text, fake.text);
});

// ---- invalid sessions ----
test('invalid session: a session cookie with one character changed is refused', async (t) => {
  const app = await withApp(t);
  await register(app);
  const { sid } = await login(app);
  const last = sid.value.slice(-1);
  const tampered = sid.value.slice(0, -1) + (last === 'A' ? 'B' : 'A');
  assert.equal((await app.request('/api/me', { cookie: `sid=${tampered}` })).status, 401);
  assert.equal((await app.request('/api/me', { cookie: sid.header })).status, 200, 'the real cookie still works');
});

test('invalid session: logging in again after logout gives a new session ID', async (t) => {
  const app = await withApp(t);
  await register(app);
  const first = (await login(app)).sid;
  await app.request('/api/logout', { method: 'POST', cookie: first.header });
  const second = (await login(app)).sid;
  assert.notEqual(first.value, second.value);
  assert.equal((await app.request('/api/me', { cookie: first.header })).status, 401);
});

test('invalid session: a badly encoded cookie value does not crash the server', async (t) => {
  const app = await withApp(t);
  const res = await app.request('/api/me', { cookie: 'sid=%E0%A4%A' });
  assert.equal(res.status, 401);
});

test('invalid session: logging in again replaces the old session', async (t) => {
  const app = await withApp(t);
  await register(app);
  const first = (await login(app)).sid;
  const second = (await login(app, USER.email, USER.password, first.header)).sid;
  assert.notEqual(first.value, second.value);
  assert.equal((await app.request('/api/me', { cookie: first.header })).status, 401);
  assert.equal((await app.request('/api/me', { cookie: second.header })).status, 200);
});

test('invalid session: logout with no session is harmless and clears the cookie', async (t) => {
  const app = await withApp(t);
  const res = await app.request('/api/logout', { method: 'POST' });
  assert.equal(res.status, 204);
  const cleared = sessionCookie(res);
  assert.ok(cleared && /expires=/i.test(cleared.line), 'the cookie should be cleared');
});

// ---- other protections ----
test('errors: a damaged stored hash is a normal failed login, with no internals shown', async (t) => {
  const app = await withApp(t);
  await register(app);
  app.store.users.get(USER.email).passwordHash = 12345; // damaged record
  const { res } = await login(app);
  assert.equal(res.status, 401);
  assert.ok(!/node_modules|\n\s+at |stack/i.test(res.text));
});

test('logging: logs never hold session IDs', async (t) => {
  const app = await withApp(t);
  await register(app);
  const { sid } = await login(app);
  await app.request('/api/logout', { method: 'POST', cookie: sid.header });
  assert.ok(!JSON.stringify(app.logs).includes(sid.value));
});

test('methods: GET /api/logout is refused with 405 and Allow: POST', async (t) => {
  const app = await withApp(t);
  const res = await app.request('/api/logout');
  assert.equal(res.status, 405);
  assert.equal(res.headers.get('allow'), 'POST');
});

test('validation: names that are not text or are too long are refused', async (t) => {
  const app = await withApp(t);
  for (const name of [123, { a: 1 }, 'n'.repeat(101)]) {
    const res = await app.request('/api/register', { method: 'POST', json: { ...USER, name } });
    assert.equal(res.status, 400);
  }
});
