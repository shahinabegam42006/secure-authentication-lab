# Vidyanta auth lab (secure version)

A small local login service for the fictional Vidyanta College student portal, built for the EdVyro Cyber Security
internship (Task 2: Secure Authentication Lab). The starter had weak passwords, sessions, errors, limits and logging;
this version fixes all of them and proves it with automated tests.

**Practice only.** The server listens on `127.0.0.1` (your computer only). Use made-up accounts with `@example.com`
emails and never type a real password into it.

- Security findings and fixes: [SECURITY-NOTE.md](SECURITY-NOTE.md)
- Test output: [test-output-before.txt](test-output-before.txt) (starter) and [test-output.txt](test-output.txt) (final)

## Run it

You need Node.js 20 or newer (22 recommended). The only dependency is `express`.

```bash
npm install
npm start          # http://localhost:4870  (small page to try register, login, "who am I" and logout)
npm test           # baseline (B1-B4) + security (S01-S22) + my own tests
npm run test:security
```

Run one test: `node --test --test-name-pattern="S07" test/security.test.js`

Use `PORT=5000 npm start` to change the port.

> The session cookie is marked `Secure`. Chrome and Firefox still accept it on `http://localhost`. Some browsers
> (for example Safari) may not, so the demo page can show "logged out" there. The automated tests are not affected.

## Endpoints

| Method and path | What it does |
|---|---|
| `POST /api/register` | Create an account (JSON: `email`, `password`, optional `name`). |
| `POST /api/login` | Log in (JSON: `email`, `password`). Sets the `sid` cookie. |
| `GET /api/me` | Returns `id`, `email`, `name`, `createdAt` of the logged-in user. |
| `POST /api/logout` | Ends the session on the server and clears the cookie. |

## Where each requirement is implemented

| ID | Requirement | Code |
|---|---|---|
| S01, S02 | Slow, salted password hash (scrypt, random 16-byte salt per password, constant-time compare) | `src/passwords.js` |
| S03, S04 | Email and password validation, common-password blocklist | `src/validation.js`, `POST /api/register` in `src/app.js` |
| S05 | Login refuses non-text email or password with 400 | `POST /api/login` in `src/app.js` |
| S06 | One generic 401 message for unknown email and wrong password (dummy hash keeps timing similar) | `POST /api/login` |
| S07, S08, S09 | 5 failures per account and 20 per IP in 15 minutes lock for 15 minutes (429 + `Retry-After`); unknown emails counted the same | `src/limiter.js`, `POST /api/login` |
| S10 | Cookie `HttpOnly; Secure; SameSite=Strict; Path=/` | `COOKIE_OPTIONS` in `src/app.js` |
| S11, S12 | 256-bit random session IDs, new ID at every login, browser-sent IDs ignored | `POST /api/login` |
| S13 | Logout is POST only and deletes the server-side session | `POST /api/logout` |
| S14, S15 | 30-minute idle and 8-hour absolute session timeouts | `currentSession()` |
| S16, S17 | `/api/me` returns only safe fields; `Cache-Control: no-store` on every `/api` answer | `publicUser()`, header middleware |
| S18, S19 | JSON only (415 otherwise), 10 KB body limit (413) | `requireJson`, `express.json` |
| S20 | Short error answers, no stack traces | error handler at the end of `src/app.js` |
| S21, S22 | No passwords or session IDs in logs; `login_success`, `login_failure`, `login_blocked` logged with `ts`, `email`, `ip` | `logEvent()` |

## Project layout

```text
src/app.js          routes, sessions, headers, error handling
src/passwords.js    scrypt hashing and verification
src/limiter.js      failure counters and 15-minute locks
src/validation.js   email, password and name checks
src/store.js        in-memory users and sessions (resets on restart)
test/               baseline.test.js, security.test.js, helpers.js (supplied, unchanged) + my-tests.test.js (mine)
data/               common-passwords.txt
public/             small demo page
```

## Private-safe repository

No real names, emails or passwords: test data uses `@example.com`. No `.env` files or keys (`.gitignore` blocks them),
and `node_modules/` is not committed. The GitHub Actions workflow in `.github/workflows/test.yml` runs `npm test` on
every push.

Fictional practice material made by EdVyro.
