# 01 — Mapping data flows (what goes out, what comes in)

Excessive data exposure and mass assignment are two sides of one mistake:
**the API's data model is wired straight to the client.** Outbound, whole
database rows are serialised into responses; inbound, request JSON is bound
straight onto database columns. So the first step this week was to map, for
every endpoint, which object it returns and which fields it accepts.

## The target

The practice target is `app/fitness_api.py`, a Flask API that binds to
`127.0.0.1:5000`. It exposes two parallel sets of routes:

- `/api/v1/*` — the **original, vulnerable** build (database `app/fittrack_v1.db`).
- `/api/v2/*` — the **hardened** build written during remediation (database
  `app/fittrack_v2.db`).

## Outbound: what each response *should* contain

The FitTrack mobile client was used as the "contract": each screen was checked
for the fields it actually renders. The API response was then compared against
that list. Anything the server sends that the screen does not render is
**excess**; it is a finding if any of it is sensitive.

| Endpoint | Auth | Screen in the app | Fields the client renders |
|----------|------|-------------------|---------------------------|
| `POST /api/v1/login` | none | Login → home | `token`, `id`, `username`, `display_name` |
| `GET /api/v1/users/me` | bearer | My profile | name, email, tier, points, weight, resting HR, card last 4 |
| `GET /api/v1/users/{id}` | bearer | Another user's public profile | `username`, `display_name`, `reward_points`, member-since |
| `GET /api/v1/leaderboard` | **none** | Leaderboard | rank, `username`, `display_name`, `reward_points` |
| `GET /api/v1/workouts/{id}` | **none** | Workout card | activity, duration, calories, points, coach badge, owner name |

## Inbound: what each write endpoint *should* accept

| Endpoint | Intended writable fields | Server-owned fields that must never be client-set |
|----------|--------------------------|-----------------------------------------------|
| `PUT /api/v1/users/me` | `display_name`, `weight_kg`, `resting_hr` | `role`, `is_admin`, `subscription_tier`, `reward_points`, `is_verified`, `email`*, `password`*, tokens/keys, `internal_notes`, `id` |
| `POST /api/v1/register` | `username`, `email`, `password` | everything else (role, tier, points, verification) |
| `POST /api/v1/workouts` | `activity`, `duration_min`, `calories`, `notes` | `user_id` (owner), `points`, `verified_by_coach`, `created_at` |

\* Email and password changes need their own flows: re-authentication and
email confirmation. A generic profile update must not change them.

## How hidden fields were discovered

An attacker does not need the source code to find properties like `is_admin`:

1. **From excessive data exposure.** `GET /api/v1/users/me` returns every
   column of the `users` table, including `role`, `is_admin`,
   `subscription_tier` and `reward_points`. The read model reveals the write
   model.
2. **From verbose errors.** A failed registration returns the SQL statement and
   the column names (`INSERT INTO users (username, password, email, ...)`).
3. **By guessing.** Burp **Param Miner** ("Guess JSON parameter"), or Intruder
   with [`../scripts/payloads/hidden_params.txt`](../scripts/payloads/hidden_params.txt),
   adds candidate property names to a valid request. The tester then watches
   which ones change the response or the stored object.

## Probing for a reaction

- **Exposure.** Log in as a low-privilege user (`bob`) and request each read
  endpoint, both for your own object and for another user's. Diff the keys
  against the contract above (Burp **Comparer** works well v1 against v2).
  Search the responses for secrets (Burp **Search** / Logger++ filter with
  [`sensitive_fields.txt`](../scripts/payloads/sensitive_fields.txt)).
- **Errors.** Send malformed input (a non-numeric id, a duplicate username, a
  wrong JSON type) and read what the error discloses.
- **Mass assignment.** Replay a legitimate update with one extra property at a
  time. Then **re-read the object**: a `200` alone proves nothing. The test
  passes only if the value was stored. Finally retry a privileged action to
  prove the impact.

The detailed results are in
[`02-excessive-data-exposure-testing.md`](02-excessive-data-exposure-testing.md),
[`03-mass-assignment-testing.md`](03-mass-assignment-testing.md) and
[`04-data-at-rest-and-in-transit.md`](04-data-at-rest-and-in-transit.md).
