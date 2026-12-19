#!/usr/bin/env python3
"""Excessive data exposure tester (OWASP API3:2019) for the FitTrack lab API.

For each read endpoint, on both the vulnerable (v1) and hardened (v2) paths:
  * lists every field the server returns,
  * compares it with the fields the client actually needs (the UI contract),
  * flags sensitive field names (payloads/sensitive_fields.txt) and
    sensitive *values* (card numbers, secrets, other users' PII).
Then probes error paths for verbose messages (tracebacks, SQL, schema,
file paths, versions) and for user-enumeration messages.

Logged in as the low-privilege lab user "bob".
Run the lab API first:  python app/fitness_api.py
Then:                   python scripts/test_data_exposure.py
"""
import re

from common import (base_url, load_lines, login, print_row, reset_lab,
                    save_evidence, send, walk_keys)

# What the FitTrack mobile client actually renders for each screen.
UI_CONTRACT = {
    "login": {"token", "user", "id", "username", "display_name", "message"},
    "users/me": {"id", "username", "display_name", "email", "role",
                 "subscription_tier", "reward_points", "is_verified",
                 "weight_kg", "resting_hr", "card_last4"},
    "users/2": {"id", "username", "display_name", "reward_points", "member_since"},
    "leaderboard": {"leaderboard", "rank", "username", "display_name", "reward_points"},
    "workouts/1": {"id", "owner", "activity", "duration_min", "calories",
                   "points", "verified_by_coach", "created_at"},
}
# Fields a user may legitimately see about *themselves* only.
SELF_OK = {"email", "role", "subscription_tier", "weight_kg", "resting_hr"}

VALUE_PATTERNS = {
    "card_number (PAN)": re.compile(r"\b(?:4\d{15}|5[1-5]\d{14})\b"),
    "reset token": re.compile(r"\brst-[0-9a-f]{8}\b"),
    "api key": re.compile(r"\bFT-[A-Z]+-[0-9a-f]{6}\b"),
    "password (seeded)": re.compile(r"Adm1n!FitTrack|alicepass123|b0bRuns5k|C4rlaCoach!"),
    "TOTP secret": re.compile(r"\b[A-Z2-7]{16}\b|\b[A-Z2-7]{10}={6}"),
}

ERROR_SIGNS = {
    "stack trace": "Traceback (most recent call last)",
    "SQL statement": "INSERT INTO",
    "SQL statement (select)": "SELECT ",
    "database path": ".db",
    "framework version": "flask",
    "interpreter version": "python",
    "constraint/schema": "constraint failed",
    "user enumeration": "does not exist",
    "user enumeration (password)": "wrong password",
}


def analyse(name, body, sensitive, self_view):
    returned, flagged = set(), set()
    for path, key, value in walk_keys(body):
        returned.add(key)
        if key in sensitive and not (self_view and key in SELF_OK):
            flagged.add(key)
    text = str(body)
    values = sorted(label for label, rx in VALUE_PATTERNS.items() if rx.search(text))
    excess = sorted(returned - UI_CONTRACT[name])
    return sorted(returned), excess, sorted(flagged), values


def test_responses(base, results, sensitive):
    print("\n[API3] Response contents vs. what the client needs  (as bob)")
    for ver in ("v1", "v2"):
        login_status, login_body, _, _ = send(
            "POST", f"{base}/api/{ver}/login",
            json={"username": "bob", "password": "b0bRuns5k"})
        token = login_body.get("token")
        calls = [
            ("login", None, login_status, login_body),
            ("users/me", "GET", None, None),
            ("users/2", "GET", None, None),        # alice's public profile
            ("leaderboard", "GET", None, None),
            ("workouts/1", "GET", None, None),     # alice's workout
        ]
        for name, method, status, body in calls:
            if method:
                status, body, _, _ = send(method, f"{base}/api/{ver}/{name}", token=token)
            returned, excess, flagged, values = analyse(
                name, body, sensitive, self_view=name in ("users/me",))
            leak = bool(flagged or values)
            verdict = "VULN" if leak else ("CLEAN" if ver == "v2" else "ok")
            detail = (f"{len(returned)} fields, {len(excess)} unneeded; "
                      f"sensitive: {', '.join(flagged + values) or 'none'}")
            print_row(verdict, f"{ver} {name}", status, detail)
            results.append({"test": "response_exposure", "version": ver,
                            "endpoint": f"/api/{ver}/{name}", "status": status,
                            "fields_returned": returned, "fields_not_needed": excess,
                            "sensitive_fields": flagged, "sensitive_values": values,
                            "vulnerable": leak, "response": body})


def test_errors(base, results):
    print("\n[API3/API7] Verbose errors and enumeration")
    probes = [
        ("non-numeric id", "GET", "workouts/abc", None),
        ("duplicate registration", "POST", "register",
         {"username": "bob", "password": "x", "email": "e"}),
        ("wrong-type field", "PUT", "users/me", {"weight_kg": {"x": 1}}),
        ("unknown user login", "POST", "login", {"username": "ghost", "password": "x"}),
        ("wrong password login", "POST", "login", {"username": "alice", "password": "x"}),
        ("unknown route", "GET", "does-not-exist", None),
    ]
    for ver in ("v1", "v2"):
        token = login(base, ver, "bob")
        for label, method, path, body in probes:
            status, resp, _, _ = send(method, f"{base}/api/{ver}/{path}",
                                      token=token, json=body)
            text = str(resp).lower()
            hits = sorted(k for k, sig in ERROR_SIGNS.items() if sig.lower() in text)
            verdict = "VULN" if hits else ("CLEAN" if ver == "v2" else "ok")
            print_row(verdict, f"{ver} {label}", status,
                      f"leaks: {', '.join(hits) or 'nothing'}")
            results.append({"test": "verbose_error", "version": ver, "probe": label,
                            "request": f"{method} /api/{ver}/{path}", "body": body,
                            "status": status, "leaks": hits, "vulnerable": bool(hits),
                            "response": resp})


def main():
    base = base_url()
    print(f"=== Excessive Data Exposure test suite against {base} ===")
    sensitive = set(load_lines("sensitive_fields.txt"))
    print(f"    sensitive field list: payloads/sensitive_fields.txt ({len(sensitive)} names)")
    reset_lab(base)
    results = []
    test_responses(base, results, sensitive)
    test_errors(base, results)
    save_evidence("data_exposure_results", results)


if __name__ == "__main__":
    main()
