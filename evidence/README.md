# Evidence

Artifacts captured during the Week 7 assessment. The deliverables ("list of
vulnerable endpoints" and "recommendations") are in
[`../docs/week-7-report.md`](../docs/week-7-report.md). The files here are the
raw proof behind them. **Screenshots are optional.**

## Files here (complete, no action needed)

- **`http_capture.txt`** — raw HTTP request/response pairs for the headline
  findings: full-row login response, another user's profile, the
  unauthenticated leaderboard dump, the verbose SQL error, bob promoting
  himself to admin and then reading the admin endpoint, admin self-registration,
  and the token in the URL. Each is shown against both the vulnerable `v1` and
  the hardened `v2` endpoint, so the before/after (including the v2 security
  headers) is visible. *Primary evidence.*
- **`run_all_output.txt`** — full transcript of `scripts/run_all.py`: every
  check with its `VULN`/`BLOCKED`/`CLEAN` verdict.
- **`data_exposure_results.json`** — per endpoint: fields returned, fields
  not needed by the client, sensitive keys/values found, full response.
- **`mass_assignment_results.json`** — per injected property: status,
  whether it was stored in the database, which columns changed, privilege
  impact before and after.
- **`data_handling_results.json`** — plaintext secrets found in each database
  file, password storage format, security-header results, token-in-URL
  results.

## Regenerating

```bash
python app/fitness_api.py          # terminal 1
python scripts/run_all.py          # terminal 2 - rewrites the *_results.json
```

## Optional: screenshots (only if you run Burp's GUI yourself)

Not required: the files above already document the attacks. If you open Burp
Suite and want to add screenshots, save them here with these names:

| Filename | What it would show |
|----------|---------------------|
| `01-repeater-leaderboard-exposure.png` | Repeater: `GET /api/v1/leaderboard` with passwords and card numbers in the response. |
| `02-comparer-v1-v2-profile.png` | Comparer: v1 vs v2 `GET /users/2`, showing the excess fields. |
| `03-repeater-mass-assignment.png` | Repeater: `PUT /api/v1/users/me` with `"role":"admin"` → `updated` includes `role`. |
| `04-param-miner-hidden-params.png` | Param Miner / Intruder output listing the writable hidden properties. |
| `05-repeater-v2-blocked.png` | Repeater: the same request on v2 → `400 unexpected fields`. |
