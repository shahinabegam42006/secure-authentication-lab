# Authentication security note

## 1. What the service does

A small local login service for a fictional college portal. People can register, log in, ask "who am I" and log out.
It runs only on `127.0.0.1`. Accounts and sessions are kept in memory, so everything is lost on restart. Each account
holds an id, an email, a name, a creation time and a password hash. Only made-up `@example.com` data is used.

## 2. What was wrong

| Requirement | What the starter did | Why it was risky |
|---|---|---|
| S01 / S02 | Passwords stored as unsalted SHA-256 hex | Fast hash with no salt: a leaked table is cracked quickly and users who share a password are visible. |
| S03 / S04 | Only checked that email and password were present | Any text accepted: weak, empty-looking or huge passwords and bad emails. |
| S05 | Login used `req.body` values as they came | `{"$ne": null}` style objects reach code that trusts types. |
| S06 | "No account found" vs "Wrong password" | Anyone can list which emails have accounts. |
| S07 / S08 / S09 | No limits at all | Unlimited password guessing and spraying. |
| S10 | `res.cookie('sid', sid)` with no flags | Cookie readable by scripts, sent over plain HTTP, sent on cross-site requests. |
| S11 / S12 | `Math.random()` IDs, and the browser's own ID was reused at login | Predictable IDs, and session fixation (attacker plants an ID, victim logs in with it). |
| S13 | Logout via any method, only cleared the cookie | A hidden image could log users out, and a copied cookie kept working. |
| S14 / S15 | Sessions never expired | A stolen or forgotten session lived forever. |
| S16 / S17 | `/api/me` returned the whole record (including the hash), cacheable | Hash exposed to the browser; shared computers and proxies could keep account data. |
| S18 / S19 | Accepted HTML forms and 5 MB bodies | Easier cross-site form posts, and memory/CPU waste. |
| S20 | Error handler returned `err.message` and `err.stack` | Maps the code for an attacker. |
| S21 / S22 | Logged the full login body, no success/failure/blocked events | Passwords (including typos of real ones) in the logs, and nothing useful to investigate an attack. |

## 3. What I changed

- **Passwords** (`src/passwords.js`): scrypt (N=16384, r=8, p=1, 64-byte key) with a new random 16-byte salt per
  password. The stored string holds the settings, so they can be raised later. Verification uses
  `crypto.timingSafeEqual`. Unknown emails are checked against a dummy hash so they take a similar time.
- **Validation** (`src/validation.js`, `/api/register`, `/api/login`): email must be text, at most 254 characters and
  look like `name@domain.tld`; password must be text, 12 to 128 characters and not in `data/common-passwords.txt`
  (case-insensitive); names are optional text up to 100 characters. Login refuses non-text values with 400.
  Emails are lower-cased, so `ASHA@Example.com` and `asha@example.com` are one account.
- **Errors** (`src/app.js`): every failed login says `Invalid email or password.`; limits say `Too many attempts.`
  The error handler answers with short messages only (400 invalid JSON, 413 too large, 500 generic).
- **Rate limits** (`src/limiter.js`): 5 failures per account and 20 per IP within 15 minutes cause a 15-minute lock
  with `429` and `Retry-After`. The key is the email whether or not the account exists. Attempts are counted
  *before* the slow password check and taken back after a correct login, so many requests sent at the same moment
  cannot get extra guesses (covered by my own test). A successful login clears the account counter. Blocked attempts
  are not counted again, so an attacker cannot extend a lock.
- **Sessions** (`src/app.js`): 32 random bytes (`base64url`, 43 characters), a new ID at every login (the old session
  is deleted and any browser-sent ID is ignored), cookie `HttpOnly; Secure; SameSite=Strict; Path=/`, 30-minute idle
  timeout and 8-hour absolute timeout, both using the injected `now()`. Expired sessions are deleted on use and
  swept at login. `POST /api/logout` deletes the server-side session; other methods get 405.
- **Requests**: `express.json` only, 10 KB limit, and 415 for any other content type on login and register. The
  starter's HTML-form parser was removed.
- **Responses**: `/api/me` returns only `id`, `email`, `name`, `createdAt`. `Cache-Control: no-store` on all `/api`
  answers. I also added `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` and a strict
  `Content-Security-Policy` (not required by the tests), and turned off `X-Powered-By`.
- **Logging** (`logEvent()`): JSON lines with `ts` (ISO, UTC), `email` and `ip` for `login_success`,
  `login_failure`, `login_blocked`, `register` and `logout`. Passwords, session IDs and request bodies are never logged.

Commit history: `git log --oneline`.

## 4. How I verified it

- Test output before: `test-output-before.txt` (5 passed, 22 failed, 5 todo)
- Test output after: `test-output.txt` (43 passed, 0 failed, 0 skipped, 0 todo). That is B1-B4, S01-S22, and 17 of my own tests.
- Supplied test files (`baseline.test.js`, `security.test.js`, `helpers.js`) are byte-identical to the pack's copies.
- GitHub Actions run: *add the link here after you push and the run finishes.*
- Extra tests I wrote (`test/my-tests.test.js`): same email in capitals logs in and is refused as a duplicate; locking one
  account does not lock another; the count restarts after a lock ends; 12 parallel guesses get only 5 attempts
  (I checked this test fails if counting is done after the password check); a successful login clears the count;
  429 answers are identical for real and unknown emails; a one-character-changed cookie is refused; a new session ID
  after logout; a badly encoded cookie does not crash; login replaces the old session; logout with no session;
  a damaged stored hash is a normal failed login; logs never hold session IDs; GET logout gets 405; bad names are refused.
- I also ran the real server and checked cookie flags, headers, generic errors and the log output with `curl`.

## 5. Trade-offs and choices

- **Lock length and abuse**: 15 minutes is short on purpose. Anyone can lock a known email by failing five times
  (the right password is refused during the lock). The per-IP limit and short lock keep the damage small. Alternatives
  are growing delays or a CAPTCHA.
- **Shared IPs**: 20 failures per IP can block a whole college behind one Wi-Fi address. `trust proxy` is off, so
  `req.ip` is the real connection address and `X-Forwarded-For` cannot be faked. Behind a proxy it must be set correctly.
- **"Email already registered"**: I kept the specific `409`. It helps real users but reveals that an email has an
  account. A real service would send an email instead of answering on screen. Register has no rate limit in this lab.
- **scrypt**: built into Node, so no extra dependency. I kept the guide's quick settings (N=16384) so tests stay fast;
  production should use stronger settings from the current OWASP Password Storage Cheat Sheet.
- **Secure cookie on HTTP**: the flag is always on, as the tests require. Most browsers allow it on `localhost`.
- **Where the counter lives**: in memory, so it resets on restart (an attacker who can crash the service resets it).

## 6. What is still missing before real use

HTTPS and HSTS in front of the service; a shared store (database or Redis) for users, sessions and counters; a rate
limit on registration (each registration costs a scrypt hash); multi-factor login; password reset and email
verification; a much larger breached-password list; storing session IDs hashed; alerting on `login_blocked` spikes;
log shipping and retention; stronger scrypt settings.

## 7. Data and privacy

No real accounts or passwords were used. Test data uses `@example.com`. No secrets, `.env` files or `node_modules`
are committed (`.gitignore` blocks them).
