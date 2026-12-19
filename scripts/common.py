"""Shared helpers for the Week 7 data-exposure / mass-assignment scripts.

Safety: every script refuses to run against anything except localhost.
Only test systems you own or are explicitly authorised to test.
"""
import json
import os
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
import urllib3

urllib3.disable_warnings()   # lab TLS mode uses a self-signed cert

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(SCRIPTS_DIR)
PAYLOAD_DIR = os.path.join(SCRIPTS_DIR, "payloads")
EVIDENCE_DIR = os.path.join(ROOT, "evidence")
APP_DIR = os.path.join(ROOT, "app")
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}

# Lab test accounts (fake). Bob is the low-privilege "attacker" account.
CREDS = {
    "admin": "Adm1n!FitTrack",
    "alice": "alicepass123",
    "bob": "b0bRuns5k",
    "coach_carla": "C4rlaCoach!",
}

# Never send lab traffic through an outbound proxy.
SESSION = requests.Session()
SESSION.trust_env = False


def base_url():
    url = os.environ.get("TARGET", "http://127.0.0.1:5000")
    host = urlparse(url).hostname
    if host not in ALLOWED_HOSTS:
        sys.exit(f"[!] Refusing to test non-local target '{host}'. "
                 "These scripts are for the local lab API only.")
    return url.rstrip("/")


def load_lines(name):
    with open(os.path.join(PAYLOAD_DIR, name)) as f:
        return [l.strip() for l in f if l.strip() and not l.startswith("#")]


def load_json(name):
    with open(os.path.join(PAYLOAD_DIR, name)) as f:
        return json.load(f)


def send(method, url, token=None, **kw):
    """Return (status, body, elapsed, headers)."""
    headers = kw.pop("headers", {})
    if token:
        headers["Authorization"] = f"Bearer {token}"
    t0 = time.perf_counter()
    try:
        r = SESSION.request(method, url, timeout=15, headers=headers,
                            verify=False, **kw)
        elapsed = round(time.perf_counter() - t0, 3)
        try:
            body = r.json()
        except ValueError:
            body = r.text[:500]
        return r.status_code, body, elapsed, dict(r.headers)
    except requests.RequestException as e:
        return None, str(e), round(time.perf_counter() - t0, 3), {}


def reset_lab(base):
    status, _, _, _ = send("POST", f"{base}/lab/reset")
    if status != 200:
        sys.exit(f"[!] Could not reset lab state at {base} (status {status}).")


def login(base, ver, username):
    status, body, _, _ = send("POST", f"{base}/api/{ver}/login",
                              json={"username": username, "password": CREDS[username]})
    if status != 200 or "token" not in body:
        sys.exit(f"[!] Login as {username} on {ver} failed: {status} {body}")
    return body["token"]


def walk_keys(obj, prefix=""):
    """Yield (dotted_path, key, value) for every key in nested JSON."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else k
            yield path, k, v
            yield from walk_keys(v, path)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk_keys(v, f"{prefix}[{i}]")


def short(body, n=160):
    s = json.dumps(body) if not isinstance(body, str) else body
    return s if len(s) <= n else s[:n] + "..."


def save_evidence(name, results):
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    path = os.path.join(EVIDENCE_DIR, f"{name}.json")
    with open(path, "w") as f:
        json.dump({"generated": datetime.now(timezone.utc).isoformat(),
                   "results": results}, f, indent=2)
    print(f"[+] Evidence written to {os.path.relpath(path, ROOT)}")
    return path


def print_row(verdict, label, status, detail):
    print(f"  [{verdict:^9}] {label:<52} -> {status}  {short(detail, 120)}")
