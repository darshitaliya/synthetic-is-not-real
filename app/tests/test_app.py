"""End-to-end tests for the Satark API: auth workflow, security controls and message checks.

Run from the app/ folder:  pytest -q
"""
import os
import tempfile

import pytest

os.environ["SATARK_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")
os.environ["SATARK_COOKIE_SECURE"] = "0"  # the test client talks plain http
os.environ.pop("SATARK_MODEL_DIR", None)

from fastapi.testclient import TestClient  # noqa: E402

from satark import detector, main  # noqa: E402

H = {"X-Requested-With": "satark"}
PW = "Strong-pass-2026"


@pytest.fixture()
def client():
    main.login_limiter.hits.clear()
    main.register_limiter.hits.clear()
    with TestClient(main.app) as c:
        yield c


def register(c, email="asha@example.com", pw=PW, name="Asha"):
    return c.post("/api/auth/register", json={"name": name, "email": email, "password": pw}, headers=H)


# ---------- registration and login ----------
def test_register_login_logout_flow(client):
    r = register(client, "flow@example.com")
    assert r.status_code == 201
    assert "satark_session" in r.cookies
    assert client.get("/api/me").json()["email"] == "flow@example.com"
    assert client.post("/api/auth/logout", headers=H).status_code == 200
    assert client.get("/api/me").status_code == 401
    r = client.post("/api/auth/login", json={"email": "FLOW@example.com", "password": PW}, headers=H)
    assert r.status_code == 200
    assert client.get("/api/me").status_code == 200


def test_session_cookie_flags(client):
    r = register(client, "cookie@example.com")
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


def test_weak_passwords_rejected(client):
    for pw in ["short1", "password123", "onlyletterslong", "1234567890123"]:
        assert register(client, "weak@example.com", pw).status_code == 422


def test_invalid_email_rejected(client):
    assert register(client, "not-an-email").status_code == 422


def test_duplicate_email_rejected(client):
    assert register(client, "dup@example.com").status_code == 201
    assert register(client, "dup@example.com").status_code == 409


def test_password_stored_as_bcrypt_hash(client):
    register(client, "hash@example.com")
    from satark import db
    with db.tx() as conn:
        h = conn.execute("SELECT password_hash FROM users WHERE email = ?", ("hash@example.com",)).fetchone()[0]
    assert h.startswith(b"$2b$") and PW.encode() not in h


def test_login_error_is_generic(client):
    register(client, "gen@example.com")
    client.post("/api/auth/logout", headers=H)
    a = client.post("/api/auth/login", json={"email": "gen@example.com", "password": "Wrong-pass-123"}, headers=H)
    b = client.post("/api/auth/login", json={"email": "nobody@example.com", "password": "Wrong-pass-123"}, headers=H)
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_account_lockout_after_failed_logins(client):
    register(client, "lock@example.com")
    client.post("/api/auth/logout", headers=H)
    for _ in range(5):
        client.post("/api/auth/login", json={"email": "lock@example.com", "password": "Wrong-pass-123"}, headers=H)
    r = client.post("/api/auth/login", json={"email": "lock@example.com", "password": PW}, headers=H)
    assert r.status_code == 423


def test_login_rate_limit(client):
    for _ in range(10):
        client.post("/api/auth/login", json={"email": "x@example.com", "password": "Wrong-pass-123"}, headers=H)
    r = client.post("/api/auth/login", json={"email": "x@example.com", "password": "Wrong-pass-123"}, headers=H)
    assert r.status_code == 429


# ---------- CSRF, headers, access control ----------
def test_csrf_header_required(client):
    r = client.post("/api/auth/register", json={"name": "A", "email": "c@example.com", "password": PW})
    assert r.status_code == 403


def test_cross_origin_blocked(client):
    r = client.post("/api/auth/register", json={"name": "A", "email": "o@example.com", "password": PW},
                    headers={**H, "Origin": "https://evil.example"})
    assert r.status_code == 403


def test_security_headers(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"


def test_api_requires_login(client):
    assert client.get("/api/messages").status_code == 401
    assert client.post("/api/messages/check", json={"text": "hi"}, headers=H).status_code == 401


def test_users_cannot_see_each_others_messages(client):
    register(client, "owner@example.com")
    mid = client.post("/api/messages/check", json={"sender": "X", "text": "Hello"}, headers=H).json()["id"]
    client.post("/api/auth/logout", headers=H)
    register(client, "other@example.com")
    assert client.get(f"/api/messages/{mid}").status_code == 404
    assert client.delete(f"/api/messages/{mid}", headers=H).status_code == 404


def test_message_length_limit(client):
    register(client, "long@example.com")
    r = client.post("/api/messages/check", json={"text": "a" * (detector.MAX_CHARS + 1)}, headers=H)
    assert r.status_code == 422


def test_sql_injection_text_is_stored_as_data(client):
    register(client, "sqli@example.com")
    text = "'); DROP TABLE users; --"
    r = client.post("/api/messages/check", json={"sender": "x", "text": text}, headers=H)
    assert r.status_code == 200
    assert client.get(f"/api/messages/{r.json()['id']}").json()["text"] == text
    assert client.get("/api/me").status_code == 200


# ---------- messages, settings, account ----------
def test_check_flags_scam_and_explains(client):
    register(client, "scam@example.com")
    r = client.post("/api/messages/check", headers=H, json={
        "sender": "+91 98xxx xxx21",
        "text": "Hi Papa, mera phone kharab ho gaya. Ye mera new number hai. Urgent 15,000 bhej do UPI pe, turant."})
    m = r.json()
    assert m["is_scam"] and m["scam_type"] == "fake relative"
    assert {"new_number", "urgency", "money"} <= {c["id"] for c in m["cues"]}


def test_check_safe_otp_notice(client):
    register(client, "safe@example.com")
    m = client.post("/api/messages/check", headers=H, json={
        "sender": "AX-XYZBNK", "text": "123456 is your OTP for login. Do not share it with anyone."}).json()
    assert not m["is_scam"]


def test_list_filter_feedback_delete(client):
    register(client, "list@example.com")
    client.post("/api/messages/check", headers=H, json={"text": "Your KYC is pending, account will be blocked today. Update at http://xyz-kyc.top"})
    client.post("/api/messages/check", headers=H, json={"text": "See you at 6 for dinner"})
    data = client.get("/api/messages").json()
    assert data["counts"] == {"all": 2, "warn": 1, "safe": 1}
    warn = client.get("/api/messages?filter=warn").json()["items"][0]
    assert client.post(f"/api/messages/{warn['id']}/feedback", json={"verdict": "scam"}, headers=H).status_code == 200
    assert client.get(f"/api/messages/{warn['id']}").json()["feedback"] == "scam"
    assert client.post(f"/api/messages/{warn['id']}/feedback", json={"verdict": "maybe"}, headers=H).status_code == 422
    assert client.delete(f"/api/messages/{warn['id']}", headers=H).status_code == 200
    assert client.get("/api/messages").json()["counts"]["all"] == 1


def test_settings_and_history_off_deletes_history(client):
    register(client, "set@example.com")
    client.post("/api/messages/check", headers=H, json={"text": "hello"})
    r = client.put("/api/settings", json={"level": "strict", "store_history": False}, headers=H)
    assert r.status_code == 200
    me = client.get("/api/me").json()
    assert me["level"] == "strict" and me["store_history"] is False
    assert client.get("/api/messages").json()["counts"]["all"] == 0
    m = client.post("/api/messages/check", headers=H, json={"text": "hello"}).json()
    assert m["id"] is None  # not stored
    assert client.put("/api/settings", json={"level": "max", "store_history": True}, headers=H).status_code == 422


def test_delete_account_requires_password_and_removes_data(client):
    register(client, "del@example.com")
    client.post("/api/messages/check", headers=H, json={"text": "hello"})
    assert client.post("/api/account/delete", json={"password": "Wrong-pass-123"}, headers=H).status_code == 401
    assert client.post("/api/account/delete", json={"password": PW}, headers=H).status_code == 200
    assert client.get("/api/me").status_code == 401
    r = client.post("/api/auth/login", json={"email": "del@example.com", "password": PW}, headers=H)
    assert r.status_code == 401


def test_model_info_reports_engine(client):
    register(client, "model@example.com")
    info = client.get("/api/model").json()
    assert info["engine"] == "demo-rules"
    assert info["paper"]["recall"]["value"] == 97.8


# ---------- detector unit tests ----------
@pytest.mark.parametrize("level,expected", [("strict", 0.35), ("balanced", 0.5), ("relaxed", 0.7)])
def test_thresholds(level, expected):
    assert detector.THRESHOLDS[level] == expected


def test_otp_request_is_flagged():
    r = detector.classify("Bank officer here. Please share the OTP you just received to stop the block.")
    assert r.is_scam and r.scam_type == "OTP theft"
