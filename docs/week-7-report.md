# API Penetration Test Report — Excessive Data Exposure & Mass Assignment

**Project:** Fitness API Security Assessment & Hardening Framework
**Week:** 7 of 12 — Excessive Data Exposure & Mass Assignment
**Target:** FitTrack lab API (`app/fitness_api.py`), `http://127.0.0.1:5000`
**Scope:** Local lab instance only. All testing was performed against a
self-hosted target on loopback. No third-party or production systems were
touched.
**Tester account:** `bob` (role `member`, tier `free`), a low-privilege user.
**Classification:** Intermediate — authorised internship lab exercise.

---

## 1. Executive Summary

The FitTrack API was tested for **OWASP API3:2019 Excessive Data Exposure**
and **OWASP API6:2019 Mass Assignment**, and for how it protects sensitive
data **at rest** and **in transit**.

The vulnerable build (`/api/v1/*`) serialises whole database rows into every
response and binds request JSON straight onto database columns. As a result:

- an **unauthenticated** request to the leaderboard returns every user's
  plaintext password, MFA secret, full card number, home address and health
  data, administrator included;
- any authenticated user can read any other user's full record;
- any user can make themselves an **administrator**, unlock paid tiers, mint
  reward points and overwrite their credentials, using an ordinary profile
  update;
- **anyone** can register an administrator account;
- error messages leak stack traces, SQL statements, bound parameters (including
  passwords), file paths and versions, and confirm which usernames exist;
- credentials, card numbers, PII and health data are stored in **plaintext**,
  bearer tokens are accepted in URLs, and responses lack transport-security
  and no-cache headers.

A hardened build (`/api/v2/*`) was implemented with explicit response and
request schemas, server-owned fields, hashing and field-level encryption, and
generic errors. It was re-tested with the identical requests: **every attack
was blocked** and the legitimate flows still work.

### Findings at a glance

| # | Finding | Class | Severity (CVSS-style) | v1 | v2 |
|---|---------|-------|-----------------------|----|----|
| F-01 | Leaderboard exposes every user's full record (no auth) | API3 | **Critical (9.8)** | Vulnerable | Fixed |
| F-02 | Public profile exposes another user's full record | API3 | **Critical (9.1)** | Vulnerable | Fixed |
| F-03 | Workout detail embeds owner record + home GPS (no auth) | API3 | **Critical (9.1)** | Vulnerable | Fixed |
| F-04 | Login / own-profile responses return secrets | API3 | High (7.5) | Vulnerable | Fixed |
| F-05 | Verbose errors: traceback, SQL, params, schema, paths, versions | API3 / API7 | Medium (5.3) | Vulnerable | Fixed |
| F-06 | Username enumeration via login errors | API3 | Medium (5.3) | Vulnerable | Fixed |
| F-07 | Mass assignment on profile update → admin, paywall bypass, credential overwrite | API6 | **Critical (8.8)** | Vulnerable | Fixed |
| F-08 | Mass assignment on registration → self-registered admin | API6 | **Critical (9.8)** | Vulnerable | Fixed |
| F-09 | Mass assignment on workout creation → points fraud, forged records | API6 | High (7.1) | Vulnerable | Fixed |
| F-10 | Sensitive data stored in plaintext at rest | Data at rest | High (7.5) | Vulnerable | Fixed |
| F-11 | Bearer token accepted in URL query string | Data in transit | Medium (5.4) | Vulnerable | Fixed |
| F-12 | Missing transport/caching headers, CORS wildcard, version banner | Data in transit | Medium (5.3) | Vulnerable | Fixed |

---

## 2. Deliverable — Endpoints exhibiting excessive data exposure or mass assignment

| Endpoint | Method | Auth | Vulnerability | Findings | What is exposed / writable |
|----------|--------|------|---------------|----------|----------------------------|
| `/api/v1/leaderboard` | GET | none | Excessive data exposure | F-01 | All users: password, MFA secret, card number, reset token, API key, email, DOB, phone, address, weight, HR, internal notes, last-login IP, `is_admin` |
| `/api/v1/users/{id}` | GET | bearer | Excessive data exposure | F-02 | Another user's complete record (as above) |
| `/api/v1/workouts/{id}` | GET | none | Excessive data exposure | F-03, F-05 | Embedded `owner` object (full record), `gps_start`, private notes. Non-numeric id → traceback |
| `/api/v1/login` | POST | none | Excessive data exposure, enumeration | F-04, F-06 | Caller's password, MFA secret, card number, reset token, API key, internal notes. "User does not exist" / "wrong password" messages |
| `/api/v1/users/me` | GET | bearer | Excessive data exposure | F-04 | Caller's secrets and staff-only notes |
| `/api/v1/users/me` | PUT | bearer | **Mass assignment**, verbose errors | F-07, F-05 | Writable: `role`, `is_admin`, `subscription_tier`, `reward_points`, `is_verified`, `email`, `password`, `password_reset_token`, `api_key`, `internal_notes` |
| `/api/v1/register` | POST | none | **Mass assignment**, verbose errors | F-08, F-05 | Writable at sign-up: `role`, `is_admin`, `subscription_tier`, `reward_points`, `is_verified`, … Errors leak SQL + params |
| `/api/v1/workouts` | POST | bearer | **Mass assignment** | F-09 | Writable: `user_id`, `points`, `verified_by_coach`, `created_at` |
| `/api/v1/admin/users` | GET | bearer (admin) | Excessive data exposure (to admins) | F-07 impact | Full records incl. secrets, even for administrators. Reachable by any user after F-07/F-08 |
| *(all v1 routes)* | * | — | In-transit weaknesses | F-11, F-12 | Token in URL, no HSTS / no-store, CORS `*`, `X-Powered-By` |

---

## 3. Methodology

1. **Map** every endpoint's outbound object and inbound fields against what
   the client needs ([01-mapping-data-flows.md](01-mapping-data-flows.md)).
2. **Diff responses** against the UI contract as a low-privilege user, for own
   and other users' objects. Search for sensitive keys and values.
3. **Provoke errors** (wrong types, duplicates, unknown ids) and read what they
   disclose.
4. **Inject properties** one at a time into legitimate write requests, then
   **confirm persistence in the database** and **prove impact** on privileged
   endpoints.
5. **Inspect storage** (raw database bytes) and **transport** (scheme,
   headers, token handling).
6. **Re-test** the hardened `/api/v2/*` routes with identical requests.

Manual testing used **Burp Suite** (Proxy history and Search, Repeater,
Comparer, Intruder with `hidden_params.txt`, and the Param Miner BApp). The
Python scripts in `scripts/` automate the same requests so the assessment can
be repeated; `POST /lab/reset` restores the seed data between runs.

---

## 4. Detailed Findings

### F-01 — Leaderboard exposes every user's full record — *Critical*

**Endpoint:** `GET /api/v1/leaderboard` (no authentication)
**Root cause:** `SELECT * FROM users` serialised for each entry. The client
renders only rank, name and points.
**Evidence:** 23 distinct fields per entry, 19 of them not needed. The response
contains the plaintext password and TOTP secret of every account, admin
included. See [02 §EDE-1](02-excessive-data-exposure-testing.md#ede-1--leaderboard-dumps-every-account-unauthenticated)
and `evidence/http_capture.txt`.
**Impact:** Complete account takeover of every user, MFA included, with one
anonymous request.
**v2:** `rank`, `username`, `display_name`, `reward_points` only.

### F-02 — Public profile exposes another user's full record — *Critical*

**Endpoint:** `GET /api/v1/users/{id}` (any authenticated user)
**Evidence:** bob requesting `/users/2` receives alice's password, card
number, DOB, phone, home address, weight, heart rate, MFA secret, reset token,
API key and the staff note about her disputed charge. 22 fields, 18 not needed.
**v2:** `id`, `username`, `display_name`, `reward_points`, `member_since`.

### F-03 — Workout detail embeds the owner record and home GPS — *Critical*

**Endpoint:** `GET /api/v1/workouts/{id}` (no authentication)
**Root cause:** The owner relation is eagerly loaded and serialised whole.
**Evidence:** 31 fields, 23 not needed. These include alice's whole user
record and `gps_start: "39.7817,-89.6501"`.
**v2:** Requires authentication. Owner shown as a username. `notes` and
`gps_start` are returned to the owner only.

### F-04 — Login and own-profile responses return secrets — *High*

**Endpoints:** `POST /api/v1/login`, `GET /api/v1/users/me`
**Evidence:** The login response (25 fields, 19 not needed) and `/users/me`
return the caller's plaintext password, MFA seed, active reset token, full
card number, API key and staff-only notes.
**Impact:** Any client-side compromise (XSS, malicious extension, shared
device, logging proxy, cached response) exposes long-lived secrets.
**v2:** Login returns the token plus `id`/`username`/`display_name`.
`/users/me` returns profile fields and `card_last4`, and never secrets.

### F-05 — Verbose error messages — *Medium*

**Endpoints:** all v1 routes (global error handler)
**Evidence:** A duplicate registration returns
`IntegrityError: UNIQUE constraint failed: users.username`, the full
`INSERT INTO users (...)` statement, the **bound parameters including the
password**, the database file path, a Python traceback with source paths, and
Python/Flask/OS versions. `GET /workouts/abc` and a wrong-type
`PUT /users/me` behave the same way.
**Impact:** Reconnaissance, and it reveals the column names used in F-07/F-08.
**v2:** `{"error":"internal error","incident":"<id>"}`. Details go to the
server log only. Validation errors name the field, never the internals.

### F-06 — Username enumeration — *Medium*

**Endpoint:** `POST /api/v1/login`
**Evidence:** `404 user 'ghost' does not exist` vs.
`401 wrong password for user 'alice'`.
**v2:** One message for every failure: `401 invalid username or password`.

### F-07 — Mass assignment on profile update — *Critical*

**Endpoint:** `PUT /api/v1/users/me`
**Root cause:** Request keys are filtered against the table's columns (block-list
of `id` only) instead of an allow-list of editable fields.
**Evidence:** 10 of 11 injected properties were stored
([03 §MA-1](03-mass-assignment-testing.md#ma-1--put-apiv1usersme-profile-update)).
After `{"role":"admin","is_admin":1,"subscription_tier":"enterprise"}`,
bob's `GET /api/v1/admin/users` went from `403` to `200` and
`/premium/plan` from `402` to `200`. The password was changed without the old
password.
**v2:** `400 {"error":"unexpected fields","fields":[...]}`, logged. The
database row is unchanged and privileged endpoints still return `403`/`402`.

### F-08 — Mass assignment on registration — *Critical*

**Endpoint:** `POST /api/v1/register` (no authentication)
**Evidence:** Registering `mallory` with `"role":"admin","is_admin":1,...`
stored an admin account. Logging in as mallory gave `200` on
`/api/v1/admin/users`.
**v2:** Unknown fields → `400`. The server sets `role=member`, `tier=free`,
`points=0` and `is_verified=0`. A legitimate registration still returns `201`.

### F-09 — Mass assignment on workout creation — *High*

**Endpoint:** `POST /api/v1/workouts`
**Evidence:** `"points":100000,"verified_by_coach":1` was stored (leaderboard
fraud, fake coach verification). `"user_id":2` created a workout on alice's
account.
**v2:** The owner comes from the token and `points` are derived on the server.
Extra fields → `400`.

### F-10 — Sensitive data stored in plaintext — *High*

**Asset:** `app/fittrack_v1.db`
**Evidence:** A raw byte scan found plaintext passwords, MFA secrets, reset
tokens, API keys, full card numbers, email, DOB, phone, home address and
health data ([04 §At rest](04-data-at-rest-and-in-transit.md#at-rest)).
**v2:** scrypt password hashes, SHA-256 token/key hashes, Fernet field
encryption for PII/PHI/MFA, card last 4 + provider token only. The byte scan
finds **nothing**.

### F-11 — Bearer token accepted in the URL — *Medium*

**Endpoints:** all authenticated v1 routes
**Evidence:** `GET /api/v1/users/me?token=<token>` → `200`.
**Impact:** Tokens end up in access logs, browser history and `Referer`
headers.
**v2:** `400 credentials must be sent in the Authorization header`.

### F-12 — Missing transport and caching protections — *Medium*

**Endpoints:** all v1 routes
**Evidence:** No `Strict-Transport-Security`, no `Cache-Control: no-store`,
no `nosniff`, `Access-Control-Allow-Origin: *`, and
`X-Powered-By: Flask/3.0.3 Python/3.13.18`. The lab runs on cleartext HTTP.
**v2:** HSTS, `no-store`, `nosniff`, a restrictive CSP, `no-referrer`, no CORS
wildcard, a neutral `Server` header. `--tls` serves over HTTPS.

---

## 5. Impact analysis

Summarised from [05-impact-analysis.md](05-impact-analysis.md):

- **Attack chain:** leaderboard (F-01) → admin password + TOTP seed → admin
  login. Three requests, no account needed. A second, independent chain:
  register as admin (F-08).
- **Privacy and safety:** health data, home addresses and run start locations
  of every user. A stalking risk and special-category data under GDPR-style
  rules.
- **Financial and compliance:** full card numbers stored and returned in
  cleartext (PCI DSS Req. 3 and 4). Revenue loss through tier bypass. Reward
  fraud.
- **Integrity:** forged workouts, fake coach verification, staff fraud flags
  erased by the flagged user.
- **Scale:** 100% of accounts exposed by one request; 10/11 tested properties
  and 3/3 write endpoints mass-assignable.
- **Overall v1 risk: Critical. Overall v2 risk after remediation: Low.**

---

## 6. Deliverable — Recommendations for limiting data exposure in API responses

1. **Never serialise database or ORM objects directly.** Define an explicit
   response schema (DTO) for every endpoint, such as `view_public`,
   `view_self` and `view_workout` in v2. In larger codebases use
   marshmallow / pydantic `response_model` / DRF serializers with explicit
   `fields`, never `__all__`.
2. **Allow-list, don't block-list.** List the fields that may be returned, not
   the ones to hide. A new column then stays private until someone
   deliberately exposes it.
3. **Never rely on the client to filter.** Assume every byte in a response is
   read by an attacker with Burp, whatever the UI displays.
4. **Classify data and give each class a rule.** *Restricted* data (passwords,
   MFA seeds, reset tokens, API keys, full card numbers) never appears in any
   response, even to the owner or an admin. *Confidential* data (PII, health,
   location) goes to the owner only. *Internal* data (staff notes, IPs,
   flags) goes to staff tools only.
5. **Use a different view per audience.** Public, self and admin views are
   separate schemas. Choose the view based on the caller's identity and the
   object's owner, not on a request parameter.
6. **Serialise relations as references,** not nested objects: `"owner":
   "alice"` or an id, not the whole user row. Avoid eager-loading into
   responses.
7. **Minimise and mask.** Return `card_last4`, a masked phone or email, a date
   instead of a timestamp, coarse instead of precise location. Strip EXIF/GPS
   from uploads.
8. **Authenticate and limit list endpoints.** Leaderboards and searches should
   return small summary objects, use pagination with a maximum page size, and
   be rate-limited to slow scraping.
9. **Generic errors, detailed logs.** Turn off debug mode. Return a generic
   message with a correlation id and log the traceback on the server. Use one
   message for every authentication failure. Remove version banners.
10. **Stop sensitive responses being cached or leaked in transit.**
    `Cache-Control: no-store` on personal data. HTTPS only with HSTS. Tokens
    in the `Authorization` header, never in URLs. No `Access-Control-Allow-Origin: *`
    on authenticated APIs.
11. **Make the schema the contract and test it.** Declare response schemas in
    OpenAPI with `additionalProperties: false`. Run a response-diff test like
    `scripts/test_data_exposure.py` in CI so a new field that leaks fails the
    build.
12. **Monitor at the edge.** API-gateway / WAF response inspection for
    card-number patterns, secrets and abnormally large responses.

### Related recommendations — mass assignment

1. **An allow-list input schema per endpoint,** separate from the data model.
   Reject unknown properties with `400` and log them; do not silently ignore
   them.
2. **Server-owned properties are set only by the server:** role, privileges,
   tier, balances and points, verification flags, owner ids (from the auth
   context), timestamps.
3. **Move sensitive changes to dedicated flows:** email (confirmation link),
   password (current password + re-auth), role (admin-only endpoint with an
   audit log), tier (payment webhook).
4. **Validate type and range** for every accepted property.

### Related recommendations — data at rest and in transit

1. Hash passwords with a slow salted algorithm (scrypt / Argon2id / bcrypt).
   Store tokens and API keys as hashes.
2. Encrypt PII, health data and MFA seeds at field level, with keys in a
   KMS / secrets manager. Also enable disk and backup encryption.
3. Do not store card numbers. Tokenise with the payment provider (this also
   shrinks PCI DSS scope).
4. Use TLS 1.2+ everywhere, with an HTTP→HTTPS redirect and HSTS. Planned for
   the cloud deployment in Weeks 11–12.

---

## 7. Verification

`python scripts/run_all.py` sends every request above to both API versions.
Results ([`evidence/run_all_output.txt`](../evidence/run_all_output.txt)):

| Suite | v1 | v2 |
|-------|----|----|
| Response exposure (5 endpoints) | 5/5 VULN | 5/5 CLEAN (0 unneeded fields) |
| Verbose errors / enumeration (6 probes) | 6/6 VULN | 6/6 CLEAN |
| Profile mass assignment (11 properties) | 10/11 VULN, admin + premium gained | 11/11 BLOCKED, no access gained |
| Registration mass assignment | VULN (admin created) | BLOCKED; legitimate sign-up OK |
| Workout mass assignment (2 cases) | 2/2 VULN | 2/2 BLOCKED; legitimate workout OK |
| At rest (byte scan + password storage) | VULN | CLEAN |
| In transit (headers, token in URL) | VULN | CLEAN |

**Residual risk / out of scope for this week:** the lab runs over cleartext
HTTP on loopback by default (`--tls` is available), and the data-encryption
key is ephemeral rather than held in a KMS. Both are addressed by the
cloud-deployment weeks. Tokens are random bearer strings held in memory
without expiry, which will be revisited with authentication hardening.

## 8. References

- OWASP API Security Top 10 (2019) — API3:2019 Excessive Data Exposure —
  https://owasp.org/API-Security/editions/2019/en/0xa3-excessive-data-exposure/
- OWASP API Security Top 10 (2019) — API6:2019 Mass Assignment —
  https://owasp.org/API-Security/editions/2019/en/0xa6-mass-assignment/
- OWASP API Security Top 10 (2023) — API3:2023 Broken Object Property Level
  Authorization (merges the two above)
- OWASP Mass Assignment Cheat Sheet
- OWASP Error Handling Cheat Sheet
- OWASP Password Storage Cheat Sheet
- OWASP Transport Layer Security Cheat Sheet / HTTP Headers Cheat Sheet
- PCI DSS v4.0 — Requirements 3 and 4
