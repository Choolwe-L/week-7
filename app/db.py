"""Database setup for the FitTrack lab API - Week 7.

Two SQLite databases are created so the difference in how sensitive data is
stored *at rest* can be inspected directly:

  * fittrack_v1.db -> used by the vulnerable /api/v1/* routes.
                      Passwords, MFA secrets, card numbers, health data and
                      tokens are all stored in PLAINTEXT.
  * fittrack_v2.db -> used by the hardened /api/v2/* routes.
                      Passwords are salted + hashed (scrypt), reset tokens and
                      API keys are SHA-256 hashed, health/PII fields are
                      encrypted with Fernet (AES-128-CBC + HMAC-SHA256), and
                      only the last 4 digits of a card are kept.

All people, cards and secrets below are fake and generated for the lab.
Card numbers are the public Visa/Mastercard *test* numbers.
"""
import hashlib
import os
import sqlite3

from cryptography.fernet import Fernet
from werkzeug.security import generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_V1 = os.path.join(BASE_DIR, "fittrack_v1.db")
DB_V2 = os.path.join(BASE_DIR, "fittrack_v2.db")

# --------------------------------------------------------------------------- #
# Encryption key for data at rest (v2).
# In production this comes from a secrets manager / KMS (Weeks 11-12).
# For the lab we accept FITTRACK_DATA_KEY or generate an ephemeral key; the
# databases are rebuilt on every start, so an ephemeral key is safe here.
# --------------------------------------------------------------------------- #
_KEY = os.environ.get("FITTRACK_DATA_KEY") or Fernet.generate_key().decode()
FERNET = Fernet(_KEY.encode())


def encrypt(value):
    if value is None:
        return None
    return FERNET.encrypt(str(value).encode()).decode()


def decrypt(token):
    if token is None:
        return None
    return FERNET.decrypt(token.encode()).decode()


def sha256(value):
    return hashlib.sha256(value.encode()).hexdigest()


# --------------------------------------------------------------------------- #
# Seed data (fake)
# --------------------------------------------------------------------------- #
USERS = [
    # id, username, email, password, display_name, role, is_admin, is_verified,
    # subscription_tier, reward_points, dob, phone, home_address, weight_kg,
    # resting_hr, card_number, mfa_secret, password_reset_token, api_key,
    # internal_notes, created_at, last_login_ip
    dict(id=1, username="admin", email="admin@fittrack.local",
         password="Adm1n!FitTrack", display_name="FitTrack Admin", role="admin",
         is_admin=1, is_verified=1, subscription_tier="enterprise",
         reward_points=0, dob="1985-02-14", phone="+1-555-0100",
         home_address="1 Admin Way, Springfield", weight_kg=82, resting_hr=58,
         card_number="4111111111111111", mfa_secret="JBSWY3DPEHPK3PXP",
         password_reset_token="rst-a91c77e0", api_key="FT-ADMIN-7f3c9e",
         internal_notes="Root account. Break-glass only.",
         created_at="2025-01-03T09:00:00Z", last_login_ip="10.0.0.5"),
    dict(id=2, username="alice", email="alice@fittrack.local",
         password="alicepass123", display_name="Alice R.", role="member",
         is_admin=0, is_verified=1, subscription_tier="premium",
         reward_points=1240, dob="1994-07-22", phone="+1-555-0142",
         home_address="42 Elm Street, Springfield", weight_kg=61, resting_hr=52,
         card_number="5555555555554444", mfa_secret="KRUGS4ZANFZSAYJA",
         password_reset_token="rst-02bd4f11", api_key="FT-ALICE-11aa02",
         internal_notes="Disputed a charge in March - refund issued.",
         created_at="2025-02-11T18:21:00Z", last_login_ip="203.0.113.24"),
    dict(id=3, username="bob", email="bob@fittrack.local",
         password="b0bRuns5k", display_name="Bob M.", role="member",
         is_admin=0, is_verified=0, subscription_tier="free",
         reward_points=310, dob="1990-11-05", phone="+1-555-0177",
         home_address="7 Oak Avenue, Shelbyville", weight_kg=77, resting_hr=64,
         card_number="4012888888881881", mfa_secret="MZXW6YTBOI======",
         password_reset_token="rst-77e01c3d", api_key="FT-BOB-55be90",
         internal_notes="Flagged: possible multi-accounting.",
         created_at="2025-03-30T07:45:00Z", last_login_ip="198.51.100.77"),
    dict(id=4, username="coach_carla", email="carla@fittrack.local",
         password="C4rlaCoach!", display_name="Coach Carla", role="coach",
         is_admin=0, is_verified=1, subscription_tier="coach",
         reward_points=5200, dob="1988-04-18", phone="+1-555-0199",
         home_address="19 River Road, Capital City", weight_kg=68, resting_hr=49,
         card_number="5105105105105100", mfa_secret="ONSWG4TFOQ======",
         password_reset_token="rst-c0ac4e88", api_key="FT-CARLA-c0ac4e",
         internal_notes="Payout account pending KYC.",
         created_at="2025-01-20T12:00:00Z", last_login_ip="192.0.2.19"),
]

WORKOUTS = [
    # id, user_id, activity, duration_min, calories, points, gps_start,
    # verified_by_coach, notes, created_at
    (1, 2, "running", 30, 320, 30, "39.7817,-89.6501", 0, "Morning 5k", "2026-12-01T06:30:00Z"),
    (2, 2, "yoga", 45, 180, 20, None, 0, "Stretch session", "2026-12-02T19:00:00Z"),
    (3, 3, "cycling", 60, 550, 60, "39.8012,-89.6440", 0, "Hill repeats", "2026-12-03T17:10:00Z"),
    (4, 3, "running", 25, 270, 25, "39.8010,-89.6437", 0, "Easy recovery", "2026-12-05T06:50:00Z"),
    (5, 4, "strength", 50, 400, 50, None, 1, "Coach-led HIIT", "2026-12-06T18:00:00Z"),
    (6, 1, "rowing", 20, 210, 20, None, 0, "Admin test entry", "2026-12-07T08:00:00Z"),
]

WORKOUT_SCHEMA = """
CREATE TABLE workouts (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    activity TEXT NOT NULL,
    duration_min INTEGER NOT NULL,
    calories INTEGER NOT NULL,
    points INTEGER NOT NULL DEFAULT 0,
    gps_start TEXT,
    verified_by_coach INTEGER NOT NULL DEFAULT 0,
    notes TEXT,
    created_at TEXT
);
"""


def connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def _fresh(path):
    for suffix in ("", "-journal", "-wal", "-shm"):
        if os.path.exists(path + suffix):
            os.remove(path + suffix)
    return connect(path)


# --------------------------------------------------------------------------- #
# v1 - everything plaintext
# --------------------------------------------------------------------------- #
def init_v1():
    conn = _fresh(DB_V1)
    conn.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            email TEXT NOT NULL,
            password TEXT NOT NULL,              -- plaintext (finding)
            display_name TEXT,
            role TEXT NOT NULL DEFAULT 'member',
            is_admin INTEGER NOT NULL DEFAULT 0,
            is_verified INTEGER NOT NULL DEFAULT 0,
            subscription_tier TEXT NOT NULL DEFAULT 'free',
            reward_points INTEGER NOT NULL DEFAULT 0,
            dob TEXT,
            phone TEXT,
            home_address TEXT,
            weight_kg REAL,
            resting_hr INTEGER,
            card_number TEXT,                    -- full PAN (finding)
            mfa_secret TEXT,
            password_reset_token TEXT,
            api_key TEXT,
            internal_notes TEXT,
            created_at TEXT,
            last_login_ip TEXT
        );
        """ + WORKOUT_SCHEMA
    )
    cols = list(USERS[0].keys())
    conn.executemany(
        f"INSERT INTO users ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
        [tuple(u[c] for c in cols) for u in USERS])
    conn.executemany("INSERT INTO workouts VALUES (?,?,?,?,?,?,?,?,?,?)", WORKOUTS)
    conn.commit()
    conn.close()


# --------------------------------------------------------------------------- #
# v2 - hashed / encrypted / minimised
# --------------------------------------------------------------------------- #
def init_v2():
    conn = _fresh(DB_V2)
    conn.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            email_enc TEXT NOT NULL,             -- Fernet-encrypted
            password_hash TEXT NOT NULL,         -- scrypt, salted
            display_name TEXT,
            role TEXT NOT NULL DEFAULT 'member',
            is_verified INTEGER NOT NULL DEFAULT 0,
            subscription_tier TEXT NOT NULL DEFAULT 'free',
            reward_points INTEGER NOT NULL DEFAULT 0,
            dob_enc TEXT,
            phone_enc TEXT,
            home_address_enc TEXT,
            weight_kg_enc TEXT,
            resting_hr_enc TEXT,
            card_last4 TEXT,                     -- PAN never stored
            card_token TEXT,                     -- reference held by payment provider
            mfa_secret_enc TEXT,
            password_reset_token_sha256 TEXT,
            api_key_sha256 TEXT,
            internal_notes TEXT,
            created_at TEXT
        );
        """ + WORKOUT_SCHEMA
    )
    for u in USERS:
        conn.execute(
            "INSERT INTO users VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (u["id"], u["username"], encrypt(u["email"]),
             generate_password_hash(u["password"]), u["display_name"], u["role"],
             u["is_verified"], u["subscription_tier"], u["reward_points"],
             encrypt(u["dob"]), encrypt(u["phone"]), encrypt(u["home_address"]),
             encrypt(u["weight_kg"]), encrypt(u["resting_hr"]),
             u["card_number"][-4:], f"tok_{sha256(u['card_number'])[:16]}",
             encrypt(u["mfa_secret"]), sha256(u["password_reset_token"]),
             sha256(u["api_key"]), u["internal_notes"], u["created_at"]))
    conn.executemany("INSERT INTO workouts VALUES (?,?,?,?,?,?,?,?,?,?)", WORKOUTS)
    conn.commit()
    conn.close()


def init_all():
    init_v1()
    init_v2()
