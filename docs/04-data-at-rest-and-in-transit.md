# 04 — Sensitive data at rest and in transit

The third objective this week: how the API stores sensitive data and how it
protects that data on the wire. Automated with
[`../scripts/test_data_handling.py`](../scripts/test_data_handling.py); raw
results in [`../evidence/data_handling_results.json`](../evidence/data_handling_results.json).

## Data classification

| Class | Fields | Handling rule |
|-------|--------|---------------|
| **Restricted: credentials** | `password`, `mfa_secret`, `password_reset_token`, `api_key` | Never stored reversibly where avoidable (hash). Never returned by any endpoint. |
| **Restricted: payment (PCI DSS)** | `card_number` | Do not store. Tokenise with the payment provider and keep only the last 4 digits. |
| **Confidential: health (PHI)** | `weight_kg`, `resting_hr`, `gps_start` | Encrypt at rest. Return to the owner only. |
| **Confidential: PII** | `email`, `dob`, `phone`, `home_address` | Encrypt at rest. Return to the owner only, masked where possible. |
| **Internal** | `internal_notes`, `last_login_ip`, `is_admin` | Never returned to members. |
| **Public** | `username`, `display_name`, `reward_points` | May appear in public views. |

---

## At rest

The script reads the **raw bytes** of each SQLite file and searches for every
seeded secret. This is what someone with a copied database file, backup,
snapshot or disk image would see.

| Check | `fittrack_v1.db` | `fittrack_v2.db` |
|-------|------------------|------------------|
| Passwords | **plaintext** (`b0bRuns5k`) | `scrypt:32768:8:1$<salt>$<hash>`, salted and slow |
| MFA (TOTP) secrets | **plaintext** | Fernet-encrypted |
| Reset tokens / API keys | **plaintext** | SHA-256 hashes (compared by hash) |
| Card numbers | **full PAN plaintext** | not stored: `card_last4` + provider token |
| Email, DOB, phone, address | **plaintext** | Fernet-encrypted (AES-128-CBC + HMAC-SHA256) |
| Weight / resting HR | **plaintext** | Fernet-encrypted |
| Plaintext secrets found by byte scan | password, mfa_secret, reset token, api_key, card_number, email, dob, phone, home_address, health data | **none** |

The v2 encryption key is read from `FITTRACK_DATA_KEY` and kept outside the
database. If the database leaks on its own, the PII is useless. In the lab an
ephemeral key is generated at start-up because the databases are rebuilt on
every run. In the cloud deployment (Weeks 11–12) the key belongs in a
KMS / secrets manager, along with disk-level encryption and encrypted backups.

**Remaining risk.** Field-level encryption protects copies of the data, not a
compromised application server, which holds the key. That is why
access-control and exposure fixes (doc 02, doc 03) still matter.

---

## In transit

| Check | v1 | v2 |
|-------|----|----|
| Scheme (lab default) | `http` (cleartext) | `http` by default; run `python app/fitness_api.py --tls` to serve over TLS |
| `Strict-Transport-Security` | missing | `max-age=63072000; includeSubDomains` |
| `Cache-Control` on personal data | missing (proxies/browsers may cache) | `no-store` + `Pragma: no-cache` |
| `X-Content-Type-Options` | missing | `nosniff` |
| CORS | `Access-Control-Allow-Origin: *` | no CORS headers (same-origin only) |
| Version banner | `X-Powered-By: Flask/3.0.3 Python/3.13.18` | none (`Server: FitTrack`) |
| Bearer token in URL `?token=` | **accepted** (`200`) | **rejected** (`400 credentials must be sent in the Authorization header`) |
| Secrets in responses | yes (doc 02) | no |

**Why the token-in-URL finding matters.** URLs are written to web-server and
proxy access logs, browser history and bookmarks, and are sent to third
parties in the `Referer` header. A session token in a URL can be stolen by
anyone with access to any of those places.

**Lab limitation.** The lab runs on loopback over plain HTTP so the traffic
can be inspected in Burp. `--tls` starts the same API with a self-signed
certificate (`ssl_context="adhoc"`) to show it working; the scripts accept
`TARGET=https://127.0.0.1:5000`. Production TLS (a CA-issued certificate,
TLS 1.2+ only, HTTP→HTTPS redirect at the load balancer) is part of the
cloud-deployment weeks.

## Reproducing

```bash
# at rest - look for plaintext secrets yourself
strings app/fittrack_v1.db | grep -E 'b0bRuns5k|4012888888881881|MZXW6YTBOI'
strings app/fittrack_v2.db | grep -E 'b0bRuns5k|4012888888881881|MZXW6YTBOI'   # no output

# in transit - compare headers
curl -si http://127.0.0.1:5000/api/v1/leaderboard | sed -n '1,12p'
curl -si http://127.0.0.1:5000/api/v2/leaderboard | sed -n '1,14p'
```
