# 02 — Excessive data exposure testing (OWASP API3:2019)

Every v1 read endpoint returned far more than the client renders, and all of
them leaked secrets. Automated with
[`../scripts/test_data_exposure.py`](../scripts/test_data_exposure.py); raw
results in [`../evidence/data_exposure_results.json`](../evidence/data_exposure_results.json).

## Root cause

The v1 handlers serialise database rows directly:

```python
row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
return jsonify(dict(row))      # the mobile app only *displays* username + points
```

The developer relied on the **client** to hide what it does not need. Every
column added to the table later also leaks automatically.

## Summary of results (logged in as `bob`)

| Endpoint | Auth | Fields returned | Not needed by client | Sensitive data in response | v2 |
|----------|------|-----------------|----------------------|----------------------------|----|
| `POST /api/v1/login` | none | 25 | 19 | bob's plaintext password, MFA secret, full card number, reset token, API key, internal notes, last-login IP | 5 fields, clean |
| `GET /api/v1/users/me` | bearer | 22 | 12 | own password, MFA secret, full card number, reset token, API key, internal fraud notes | 11 fields, clean |
| `GET /api/v1/users/2` | bearer | 22 | 18 | **alice's** password, email, DOB, phone, home address, weight, resting HR, card number, MFA secret, reset token, API key | 5 fields, clean |
| `GET /api/v1/leaderboard` | **none** | 23 (×4 users) | 19 | **every** user's full record, admin included | 5 fields, clean |
| `GET /api/v1/workouts/1` | **none** | 31 | 23 | alice's full user record (embedded `owner` object) + GPS start point of her run | 8 fields, clean |

("Fields" counts distinct keys, nested objects included.)

---

## EDE-1 — Leaderboard dumps every account (unauthenticated)

**Request** (no token):
```http
GET /api/v1/leaderboard
```

**Observed response** (trimmed, 1 of 4 entries):
```json
{"leaderboard":[{"id":4,"username":"coach_carla","email":"carla@fittrack.local",
 "password":"C4rlaCoach!","role":"coach","is_admin":0,"subscription_tier":"coach",
 "reward_points":5200,"dob":"1988-04-18","phone":"+1-555-0199",
 "home_address":"19 River Road, Capital City","weight_kg":68.0,"resting_hr":49,
 "card_number":"5105105105105100","mfa_secret":"ONSWG4TFOQ======",
 "password_reset_token":"rst-c0ac4e88","api_key":"FT-CARLA-c0ac4e",
 "internal_notes":"Payout account pending KYC.", ...}, ...]}
```

The app shows four names and four point totals. One unauthenticated request
gives an attacker the password **and** MFA secret for every account, admin
included. Those two are enough to log in as anyone and generate valid MFA codes.

## EDE-2 — "Public" profile returns another user's full record

**Request:** `GET /api/v1/users/2` with bob's token → alice's complete row
(password `alicepass123`, card `5555555555554444`, DOB, phone, home address,
weight, resting heart rate, MFA secret, reset token, API key, internal notes
about a disputed charge). See `evidence/http_capture.txt`.

## EDE-3 — Workout detail embeds the owner object and home GPS

`GET /api/v1/workouts/1` (no auth) returns the workout **plus** an eagerly
loaded `owner` object containing alice's entire user row. It also returns
`gps_start: "39.7817,-89.6501"`, the start of a morning run, which in practice
is usually a home address. This is a typical ORM "eager loading" leak: the
relation was serialised whole.

## EDE-4 — Login and own-profile responses over-share

Even data about *yourself* should be limited. The login response and
`/users/me` return the MFA seed, the active password-reset token, the
plaintext password, the full card number and staff-only `internal_notes`
("Flagged: possible multi-accounting"). Any XSS, malicious browser extension,
shared device, proxy log or cached response then exposes them.

---

## Verbose errors (EDE-5) and user enumeration (EDE-6)

| Probe | v1 response | What leaked | v2 response |
|-------|-------------|-------------|-------------|
| `GET /workouts/abc` | `500` | full Python traceback, source file paths, DB file path, Python/Flask/OS versions | `404 {"error":"not found"}` |
| `POST /register` duplicate `bob` | `500` | `IntegrityError: UNIQUE constraint failed: users.username`, **the SQL statement with column names**, the **bound parameters (password included)**, traceback | `400 {"error":"invalid value for 'email'"}` |
| `PUT /users/me` `{"weight_kg":{"x":1}}` | `500` | `UPDATE users SET weight_kg = ? ...`, traceback, paths | `400 {"error":"invalid value for 'weight_kg'"}` |
| login, unknown user | `404 user 'ghost' does not exist` | username enumeration | `401 invalid username or password` |
| login, wrong password | `401 wrong password for user 'alice'` | confirms account exists | `401 invalid username or password` |
| unknown route | `404` + Python/Flask/OS versions | stack fingerprint | `404 {"error":"not found"}` |

**Observed** (duplicate registration, trimmed):
```json
{"error":"IntegrityError: UNIQUE constraint failed: users.username",
 "query":"INSERT INTO users (username, password, email, created_at) VALUES (?, ?, ?, ?)",
 "params":["bob","x","e","now"],
 "database":"/home/user/week-7/app/fittrack_v1.db",
 "traceback":["Traceback (most recent call last):", ...],
 "server":{"python":"3.13.18 ...","flask":"3.0.3","platform":"Linux-..."}}
```

Verbose errors leak information on their own. They also **feed the next
attack**: the SQL statement tells the attacker that `users` columns can be
written by the registration endpoint. That is the clue followed in
[`03-mass-assignment-testing.md`](03-mass-assignment-testing.md).

---

## Reproducing in Burp Suite

1. **Proxy → HTTP history**: log in as `bob` through the proxy, then browse
   the leaderboard, a profile and a workout.
2. **Search** (Burp menu → Search, or Logger++ filter) for each term in
   [`sensitive_fields.txt`](../scripts/payloads/sensitive_fields.txt), for
   example `card_number`, `mfa_secret`, `password`. Every v1 response matches;
   no v2 response does.
3. **Repeater**: send `GET /api/v1/users/2`, then `/users/3`, `/users/4`. Each
   returns another full record.
4. **Comparer**: paste the v1 and v2 responses for the same endpoint into
   Comparer → *Words*. The diff is the list of excess fields.
5. **Repeater** errors: send `GET /api/v1/workouts/abc` and the duplicate
   registration, and read the stack trace and SQL in the response.

## Fix (v2)

- An explicit **response schema per view** (`view_public`, `view_self`,
  `view_login`, `view_workout`, `view_admin` in `app/fitness_api.py`). Only
  allow-listed fields are serialised, so a new column cannot leak by default.
- Different views for **self vs. others**. Private workout fields
  (`notes`, `gps_start`) go to the owner only.
- Relations serialised as a **name, not an object** (`"owner": "alice"`).
- Secrets are **never** in any view, even for the account owner or an admin.
- A generic error handler: `{"error":"internal error","incident":"<id>"}` to
  the client, full details to the server log only. One login message for
  every failure.
