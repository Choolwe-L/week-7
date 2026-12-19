# Scripts

Custom Python security scripts for the Week 7 assessment (excessive data
exposure, mass assignment, sensitive-data handling). They send requests to the
local FitTrack API, print a `VULN`/`BLOCKED`/`CLEAN` verdict per check, and
save raw evidence to [`../evidence/`](../evidence).

> **Authorisation.** Every script targets `http://127.0.0.1:5000` by default and
> **refuses any non-loopback host** (see `common.py`). Only run these against
> systems you own or have written permission to test.

## Prerequisites

```bash
pip install -r ../app/requirements.txt
python ../app/fitness_api.py      # start the target in another terminal
```

## Scripts

| Script | What it does |
|--------|--------------|
| `common.py` | Shared helpers: localhost-only guard, request sender, lab login/reset, JSON key walker, evidence writer. |
| `test_data_exposure.py` | API3 — compares each response with the fields the client needs, flags sensitive keys and values, probes verbose errors and username enumeration. |
| `test_mass_assignment.py` | API6 — injects privileged properties into profile update, registration and workout creation; confirms persistence **in the database**; proves impact on admin/premium endpoints. |
| `test_data_handling.py` | At rest: byte-scans the SQLite files for plaintext secrets and checks password storage. In transit: scheme, security/caching headers, CORS, banners, token-in-URL. |
| `run_all.py` | Health-checks the target, then runs all three suites in order. |

## Usage

```bash
# from the scripts/ directory, with the API running
python run_all.py

# or one suite at a time
python test_data_exposure.py
python test_mass_assignment.py
python test_data_handling.py
```

Each suite calls `POST /lab/reset` first, so runs are repeatable. Each run
rewrites the matching `../evidence/*_results.json`. To point at a different
*local* port or at TLS mode, set `TARGET`, e.g.
`TARGET=https://127.0.0.1:5000` after starting the API with `--tls`.

## `payloads/`

Usable both by these scripts and by Burp Suite:

- `payloads/sensitive_fields.txt` — sensitive property names (Burp Search /
  Logger++ filter; drives the exposure checks).
- `payloads/mass_assignment.json` — privileged properties and values to inject,
  with the abuse category of each.
- `payloads/hidden_params.txt` — candidate property names for blind discovery
  (Intruder Sniper list; complements the Param Miner BApp).
