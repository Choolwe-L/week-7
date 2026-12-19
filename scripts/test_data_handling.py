#!/usr/bin/env python3
"""Sensitive-data handling assessment (at rest and in transit) for the lab API.

At rest:
  * scans the raw bytes of each lab SQLite file for the seeded secrets
    (passwords, card numbers, MFA secrets, tokens, PII, health data),
  * checks how passwords are stored (plaintext vs. salted hash).
In transit:
  * checks the scheme in use and transport/caching security headers,
  * checks whether bearer tokens are accepted in the URL query string,
  * checks for CORS wildcards and server/framework version disclosure.

Run the lab API first:  python app/fitness_api.py   (add --tls for HTTPS)
Then:                   python scripts/test_data_handling.py
"""
import os
import sqlite3
import sys
from urllib.parse import urlparse

from common import APP_DIR, base_url, login, print_row, reset_lab, save_evidence, send

sys.path.insert(0, APP_DIR)
from db import USERS  # noqa: E402  (seed data = ground truth for the scan)

DB = {"v1": os.path.join(APP_DIR, "fittrack_v1.db"),
      "v2": os.path.join(APP_DIR, "fittrack_v2.db")}

SECRET_FIELDS = {
    "password": "credential", "mfa_secret": "credential",
    "password_reset_token": "credential", "api_key": "credential",
    "card_number": "payment (PCI)", "email": "PII", "dob": "PII",
    "phone": "PII", "home_address": "PII",
}

HEADER_CHECKS = [
    # header, expectation, description
    ("Strict-Transport-Security", lambda v: v and "max-age" in v, "HSTS"),
    ("Cache-Control", lambda v: v and "no-store" in v, "no caching of personal data"),
    ("X-Content-Type-Options", lambda v: v == "nosniff", "nosniff"),
    ("Access-Control-Allow-Origin", lambda v: v != "*", "no CORS wildcard"),
    ("X-Powered-By", lambda v: v is None, "no framework version banner"),
    ("Server", lambda v: not v or ("Python" not in v and "Werkzeug" not in v),
     "no server version banner"),
]


def test_at_rest(results):
    print("\n[At rest] Plaintext secrets in the database files")
    for ver in ("v1", "v2"):
        with open(DB[ver], "rb") as f:
            raw = f.read()
        found = {}
        for u in USERS:
            for field, category in SECRET_FIELDS.items():
                if str(u[field]).encode() in raw:
                    found.setdefault(field, category)
        # Health data is numeric; check the column itself rather than raw bytes.
        conn = sqlite3.connect(DB[ver])
        conn.row_factory = sqlite3.Row
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(users)")]
        if "weight_kg" in cols:
            found["weight_kg / resting_hr"] = "health data (PHI)"
        pw_col = "password" if "password" in cols else "password_hash"
        sample = conn.execute(f"SELECT {pw_col} FROM users WHERE id = 3").fetchone()[0]
        conn.close()
        hashed = sample.startswith(("scrypt:", "pbkdf2:", "$2b$", "$argon2"))
        verdict = "VULN" if found else "CLEAN"
        print_row(verdict, f"{ver} {os.path.basename(DB[ver])}", "-",
                  f"plaintext: {', '.join(found) or 'none'}")
        print_row("VULN" if not hashed else "CLEAN", f"{ver} password storage", "-",
                  f"column '{pw_col}' sample: {sample[:28]}...")
        results.append({"test": "at_rest", "version": ver, "database": DB[ver],
                        "plaintext_fields": found, "password_column": pw_col,
                        "password_hashed": hashed, "password_sample": sample[:28],
                        "vulnerable": bool(found) or not hashed})


def test_in_transit(base, results):
    print("\n[In transit] Transport security, caching and token handling")
    scheme = urlparse(base).scheme
    print_row("WARN" if scheme != "https" else "OK", f"scheme in use: {scheme}", "-",
              "credentials and health data cross the wire in cleartext"
              if scheme != "https" else "TLS in use")
    results.append({"test": "scheme", "scheme": scheme, "vulnerable": scheme != "https"})
    for ver in ("v1", "v2"):
        token = login(base, ver, "bob")
        status, _, _, headers = send("GET", f"{base}/api/{ver}/users/me", token=token)
        failed = []
        for name, ok, desc in HEADER_CHECKS:
            value = headers.get(name)
            if not ok(value):
                failed.append(f"{desc} ({name}: {value})")
        print_row("VULN" if failed else "CLEAN", f"{ver} response headers", status,
                  "; ".join(failed) or "all checks passed")
        q_status, q_body, _, _ = send("GET", f"{base}/api/{ver}/users/me?token={token}")
        accepted = q_status == 200
        print_row("VULN" if accepted else "BLOCKED", f"{ver} token in URL query string",
                  q_status, "accepted - ends up in logs, history, Referer"
                  if accepted else q_body)
        results.append({"test": "in_transit", "version": ver,
                        "headers": {k: headers.get(k) for k, _, _ in HEADER_CHECKS},
                        "failed_checks": failed,
                        "token_in_query_accepted": accepted,
                        "vulnerable": bool(failed) or accepted})


def main():
    base = base_url()
    print(f"=== Sensitive data handling (at rest / in transit) against {base} ===")
    reset_lab(base)
    results = []
    test_at_rest(results)
    test_in_transit(base, results)
    save_evidence("data_handling_results", results)


if __name__ == "__main__":
    main()
