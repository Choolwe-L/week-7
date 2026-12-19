# Fitness API Security Assessment & Hardening Framework

**Internship project · JPR Solutions · Cybersecurity · Fitness & Wellness**

A 12-week project that takes a Flask-based Fitness API through a full API
security lifecycle: reconnaissance, manual and automated penetration testing,
reporting, and hardening with secure cloud deployment.

> **This repository currently covers Week 7 of 12.**

---

## Week 7 — Excessive Data Exposure & Mass Assignment · *Intermediate*

### The problem
Discover how APIs can unintentionally expose sensitive data, or let clients
modify data they shouldn't, harming privacy and data integrity. Then harden
the API against both.

### What was done this week
- **Examined API responses** for sensitive data the client doesn't need:
  internal IDs, full user records, secrets, PII and health data. Also checked
  for **verbose error messages** (stack traces, SQL, schema, versions).
- **Tested for mass assignment** by sending extra fields (`role`, `is_admin`,
  `subscription_tier`, `reward_points`, `user_id`, …) to regular update and
  create endpoints, then confirmed the changes were stored and proved the
  privilege impact.
- **Assessed sensitive-data handling at rest** (byte-level scan of the
  database files, password storage) **and in transit** (scheme, HSTS,
  caching, CORS, banners, tokens in URLs).
- **Analysed the impact** of the exposure: account takeover chain, privacy
  and physical-safety risk, PCI DSS, revenue and integrity.
- **Hardened** every flaw in `/api/v2/*` and re-tested with identical requests.

### Deliverables (Week 7)
| Deliverable | Where |
|-------------|-------|
| List of endpoints with excessive data exposure or mass assignment | [`docs/week-7-report.md` §2](docs/week-7-report.md#2-deliverable--endpoints-exhibiting-excessive-data-exposure-or-mass-assignment) |
| Recommendations for limiting data exposure in API responses | [`docs/week-7-report.md` §6](docs/week-7-report.md#6-deliverable--recommendations-for-limiting-data-exposure-in-api-responses) |
| Response / error examination | [`docs/02-excessive-data-exposure-testing.md`](docs/02-excessive-data-exposure-testing.md) |
| Mass assignment testing | [`docs/03-mass-assignment-testing.md`](docs/03-mass-assignment-testing.md) |
| Data at rest and in transit | [`docs/04-data-at-rest-and-in-transit.md`](docs/04-data-at-rest-and-in-transit.md) |
| Impact analysis | [`docs/05-impact-analysis.md`](docs/05-impact-analysis.md) |
| Custom Python security scripts | [`scripts/`](scripts) |
| Hardened, securely configured Flask API | [`app/fitness_api.py`](app/fitness_api.py) (`/api/v2/*`) |
| Evidence (raw HTTP, transcripts, JSON) | [`evidence/`](evidence) |

---

## Repository layout

```
.
├── app/
│   ├── fitness_api.py        # Local target: /api/v1/* (vulnerable) + /api/v2/* (hardened)
│   ├── db.py                 # v1 DB (plaintext) + v2 DB (hashed / encrypted) setup
│   └── requirements.txt
├── docs/
│   ├── 01-mapping-data-flows.md
│   ├── 02-excessive-data-exposure-testing.md
│   ├── 03-mass-assignment-testing.md
│   ├── 04-data-at-rest-and-in-transit.md
│   ├── 05-impact-analysis.md
│   └── week-7-report.md      # full penetration-test report (findings + recommendations)
├── scripts/
│   ├── common.py             # shared helpers (localhost-only guard, evidence saver)
│   ├── test_data_exposure.py
│   ├── test_mass_assignment.py
│   ├── test_data_handling.py
│   ├── run_all.py            # runs all three suites
│   ├── payloads/             # field lists (also for Burp Search / Intruder)
│   └── README.md
├── evidence/
│   ├── http_capture.txt
│   ├── run_all_output.txt
│   ├── data_exposure_results.json / mass_assignment_results.json / data_handling_results.json
│   └── README.md
└── README.md
```

## Quick start

> ⚠️ **Scope & authorisation.** The target API here is built for this project,
> is *intentionally vulnerable*, and binds to `127.0.0.1` only. Never deploy it
> or expose it to a network. Only use these techniques against systems you own
> or have **written permission** to test. The scripts refuse any non-loopback
> target.

### 1. Run the target API
```bash
cd app
pip install -r requirements.txt
python fitness_api.py          # serves http://127.0.0.1:5000
# python fitness_api.py --tls  # same API over HTTPS (self-signed)
```

### 2. Run the full assessment
```bash
python scripts/run_all.py      # from the repo root, in a second terminal
```
Or one suite at a time: `python scripts/test_data_exposure.py`,
`test_mass_assignment.py`, `test_data_handling.py`. Each resets the lab data,
prints a verdict per check and writes evidence to `evidence/`.

### 3. Reproduce a single finding in Burp / curl
Each note in [`docs/`](docs) has a **Burp Suite** section. Example (bob makes
himself admin through mass assignment):
```bash
TOKEN=$(curl -s -X POST http://127.0.0.1:5000/api/v1/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"bob","password":"b0bRuns5k"}' | python -c 'import sys,json;print(json.load(sys.stdin)["token"])')

curl -s -X PUT http://127.0.0.1:5000/api/v1/users/me \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"display_name":"Bob M.","role":"admin","is_admin":1}'

curl -s http://127.0.0.1:5000/api/v1/admin/users -H "Authorization: Bearer $TOKEN"   # 200
```
Reset the lab with `curl -X POST http://127.0.0.1:5000/lab/reset`.

## Practice target — test data
Fake accounts seeded into the API (plaintext/weak secrets *on purpose* in v1,
so there are obvious findings to report). Card numbers are public test numbers.

| Username | Password | Role / tier | Notes |
|----------|----------|-------------|-------|
| `admin` | `Adm1n!FitTrack` | admin / enterprise | |
| `alice` | `alicepass123` | member / premium | victim account |
| `bob` | `b0bRuns5k` | member / free | **tester / attacker account** |
| `coach_carla` | `C4rlaCoach!` | coach / coach | |

## Findings captured this week
See [`docs/week-7-report.md`](docs/week-7-report.md). Summary: the v1 API
returned whole database rows everywhere. One unauthenticated leaderboard
request exposed every user's password, MFA secret, card number, address and
health data. All three write endpoints were mass-assignable, which let a
member become admin, bypass the paywall, mint points and forge records.
Secrets were stored in plaintext, and tokens were accepted in URLs. All 12
findings are mapped to **OWASP API3:2019** and **API6:2019** (merged as
**API3:2023 BOPLA**). Every flaw was fixed in the hardened `/api/v2/*` build,
which blocked the identical requests.

---

*Educational security testing performed against a self-owned local target.*
