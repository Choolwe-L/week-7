# 05 — Impact analysis

This note looks at what the findings in docs 02–04 mean for FitTrack's users
and the business, and how they chain together.

## 1. How the findings chain together

Each finding is serious on its own. Chained, they give an unauthenticated
attacker full control of the platform in **three requests**:

```
 (1) GET /api/v1/leaderboard                         no account needed
         │  returns every user's password + MFA secret, admin included
         ▼
 (2) POST /api/v1/login {"username":"admin", ...}    log in as admin
         │  MFA codes can be generated from the leaked TOTP secret
         ▼
 (3) Full admin access, every account, every record
```

Mass assignment gives a second, independent route to the same place:

```
 (1) POST /api/v1/register {"role":"admin","is_admin":1, ...}
         │  the response even confirms role=admin
         ▼
 (2) GET /api/v1/admin/users  → 200, every user's full record
```

Exposure and mass assignment also **feed each other**. The over-shared
`/users/me` response and the verbose SQL error list the exact property names
(`role`, `is_admin`, `subscription_tier`, `reward_points`) an attacker then
writes through mass assignment. No guessing is needed.

## 2. Who is harmed and how

| Impact area | Caused by | Consequence |
|-------------|-----------|-------------|
| **Account takeover (all users)** | EDE-1/2 (passwords, MFA seeds, reset tokens), MA-1 (email/password/reset-token overwrite) | Attacker logs in as anyone. MFA does not help because the seed has leaked. |
| **Privacy: health data** | EDE-1/2/3, plaintext at rest | Weight, resting heart rate and activity history of every user. In many jurisdictions this is special-category health data (e.g. GDPR Art. 9), with notification duties and fines. |
| **Physical safety** | EDE-1/2 (home address), EDE-3 (run start GPS) | Combined with activity times, this shows where a named person is likely to be and when. A stalking risk; the known abuse pattern for fitness apps. |
| **Financial / PCI DSS** | EDE-1/2 (full card numbers), plaintext PAN at rest | Card fraud. Storing and transmitting full PANs in cleartext breaches PCI DSS Requirement 3 (protect stored account data) and Requirement 4 (encrypt in transit). |
| **Revenue loss** | MA-1 `subscription_tier` | Any free user can unlock premium/enterprise features. |
| **Fraud / integrity** | MA-1 `reward_points`, MA-3 `points` / `verified_by_coach` | Leaderboard prizes and rewards can be claimed with fake points. The "coach verified" badge becomes meaningless. |
| **Data integrity** | MA-3 `user_id`, MA-1 `internal_notes` | Workouts forged onto other people's accounts. Staff fraud flags ("possible multi-accounting") erased by the flagged user. |
| **Insider-only information** | EDE-1/2/4 | Staff notes such as "disputed a charge" and "payout pending KYC" are visible to users. This is a defamation and trust problem as well as a leak. |
| **Reconnaissance** | EDE-5/6 | Stack versions, file paths, schema and valid usernames make every other attack cheaper. |

## 3. Scale

- **4 of 4 accounts (100%)** are exposed by a single unauthenticated request
  (`/leaderboard`). In production the same endpoint is usually paginated, so
  the whole user base can be scraped page by page.
- **10 of 11** tested properties were writable through the profile update.
  Only `id` was protected.
- **3 of 3** write endpoints were vulnerable to mass assignment.
- **12+ classes of sensitive data** were stored in plaintext (credentials,
  payment, PII, health).

## 4. Likelihood

High. Every exploit uses an ordinary HTTP client and documented endpoints. No
special tools, timing or race conditions are needed. Excessive data exposure
needs no "attack" at all: the data is in normal responses and visible in any
browser's developer tools or a proxy such as Burp. These flaws are often found
by curious users, not just attackers.

## 5. Overall rating

| Area | Rating |
|------|--------|
| Confidentiality | **Critical**: complete disclosure of credentials, payment, health and location data |
| Integrity | **Critical**: privilege escalation to admin; tampering with points, tiers, records |
| Availability | Low: no direct DoS, but an admin takeover could delete data |
| Overall (v1) | **Critical** |
| Overall (v2, after remediation) | **Low**: all tested vectors blocked. Residual items are listed in the report. |
