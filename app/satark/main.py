"""Satark: web app that warns users about scam text messages.

Run:  uvicorn satark.main:app --host 127.0.0.1 --port 8000   (from the app/ folder)
"""
from __future__ import annotations

import json
import os
import time
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import db, detector
from .security import (COOKIE_SECURE, DUMMY_HASH, EMAIL_RE, LOCK_SECONDS, MAX_FAILED, SECURITY_HEADERS,
                       SESSION_COOKIE, SESSION_TTL, RateLimiter, check_password, hash_password,
                       new_session_token, password_problem, token_hash)

STATIC = os.path.join(os.path.dirname(__file__), "static")


@asynccontextmanager
async def lifespan(_app):
    db.init()
    yield


app = FastAPI(title="Satark", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
login_limiter = RateLimiter(limit=10, window=15 * 60)      # per IP
register_limiter = RateLimiter(limit=5, window=60 * 60)    # per IP
check_limiter = RateLimiter(limit=60, window=60)           # per user

# Results reported in the paper for XLM-R trained on real messages (real test set, single run, seed 1).
PAPER_METRICS = {
    "model": "XLM-R base fine-tuned on real messages",
    "test_messages": 24588,
    "recall": {"value": 97.8, "ci": [97.5, 98.1]},
    "false_alarm_rate": {"value": 2.2, "ci": [2.0, 2.4]},
    "macro_f1_by_language": {"English": 97.6, "Hindi": 90.8, "Hinglish": 93.7},
    "per_1000_with_100_scams": {"caught": 98, "missed": 2, "false_alarms": 20},
    "synthetic_only_same_model": {"caught": 74, "false_alarms": 81},
    "note": "Single run on public data; see the paper for limitations.",
}


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # CSRF defence: state-changing API calls must come from our own script (custom header + same origin).
    if request.url.path.startswith("/api/") and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        if request.headers.get("x-requested-with") != "satark":
            return JSONResponse({"detail": "Missing request header."}, status_code=403)
        origin = request.headers.get("origin")
        if origin and origin.rstrip("/") != f"{request.url.scheme}://{request.url.netloc}":
            return JSONResponse({"detail": "Cross-site request blocked."}, status_code=403)
        if int(request.headers.get("content-length") or 0) > 16_000:
            return JSONResponse({"detail": "Request too large."}, status_code=413)
    response = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        response.headers.setdefault(k, v)
    if COOKIE_SECURE:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


# ---------------- models ----------------
class RegisterIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=200)


class LoginIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=200)


class CheckIn(BaseModel):
    sender: str = Field(default="Unknown", max_length=60)
    text: str = Field(min_length=1, max_length=detector.MAX_CHARS)


class FeedbackIn(BaseModel):
    verdict: str = Field(pattern="^(safe|scam)$")


class SettingsIn(BaseModel):
    level: str = Field(pattern="^(strict|balanced|relaxed)$")
    store_history: bool


class DeleteAccountIn(BaseModel):
    password: str = Field(min_length=1, max_length=200)


# ---------------- sessions ----------------
def _set_session(response: Response, user_id: int) -> None:
    token, th = new_session_token()
    now = time.time()
    with db.tx() as conn:
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
        conn.execute("INSERT INTO sessions(token_hash, user_id, created_at, expires_at) VALUES (?,?,?,?)",
                     (th, user_id, now, now + SESSION_TTL))
    response.set_cookie(SESSION_COOKIE, token, max_age=SESSION_TTL, httponly=True, secure=COOKIE_SECURE,
                        samesite="strict", path="/")


def current_user(request: Request) -> dict:
    token = request.cookies.get(SESSION_COOKIE)
    if not token or len(token) > 100:
        raise HTTPException(401, "Please log in.")
    with db.tx() as conn:
        row = conn.execute(
            "SELECT u.id, u.email, u.name, u.level, u.store_history FROM sessions s JOIN users u ON u.id = s.user_id "
            "WHERE s.token_hash = ? AND s.expires_at > ?", (token_hash(token), time.time())).fetchone()
    if not row:
        raise HTTPException(401, "Your session has ended. Please log in again.")
    return dict(row)


# ---------------- auth ----------------
@app.post("/api/auth/register", status_code=201)
def register(body: RegisterIn, request: Request, response: Response):
    if not register_limiter.allow(client_ip(request)):
        raise HTTPException(429, "Too many sign-ups from this network. Try again later.")
    email = body.email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(422, "Enter a valid e-mail address.")
    problem = password_problem(body.password, email)
    if problem:
        raise HTTPException(422, problem)
    pw_hash = hash_password(body.password)
    with db.tx() as conn:
        if conn.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
            raise HTTPException(409, "An account with this e-mail already exists. Try logging in.")
        cur = conn.execute("INSERT INTO users(email, name, password_hash, created_at) VALUES (?,?,?,?)",
                           (email, body.name.strip(), pw_hash, time.time()))
        uid = cur.lastrowid
    _set_session(response, uid)
    return {"ok": True}


@app.post("/api/auth/login")
def login(body: LoginIn, request: Request, response: Response):
    if not login_limiter.allow(client_ip(request)):
        raise HTTPException(429, "Too many attempts. Wait 15 minutes and try again.")
    email = body.email.strip().lower()
    generic = HTTPException(401, "E-mail or password is incorrect.")
    with db.tx() as conn:
        user = conn.execute("SELECT id, password_hash, failed_logins, locked_until FROM users WHERE email = ?",
                            (email,)).fetchone()
        if not user:
            check_password(body.password, DUMMY_HASH)  # same time as a real check
            raise generic
        if user["locked_until"] > time.time():
            raise HTTPException(423, "Account locked after repeated failed logins. Try again in 15 minutes.")
        ok = check_password(body.password, user["password_hash"])
        if ok:
            conn.execute("UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?", (user["id"],))
        else:
            fails = user["failed_logins"] + 1
            locked = time.time() + LOCK_SECONDS if fails >= MAX_FAILED else 0
            conn.execute("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                         (0 if locked else fails, locked, user["id"]))
    if not ok:  # raised after the block so the failed-login count is committed
        raise generic
    _set_session(response, user["id"])
    return {"ok": True}


@app.post("/api/auth/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        with db.tx() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash(token),))
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@app.get("/api/me")
def me(user: dict = Depends(current_user)):
    return {"name": user["name"], "email": user["email"], "level": user["level"],
            "store_history": bool(user["store_history"])}


# ---------------- messages ----------------
def _row_to_msg(r) -> dict:
    return {"id": r["id"], "sender": r["sender"], "text": r["body"], "is_scam": bool(r["is_scam"]),
            "probability": r["probability"], "scam_type": r["scam_type"], "confidence": r["confidence"],
            "cues": json.loads(r["cues_json"]), "engine": r["engine"], "feedback": r["feedback"],
            "created_at": r["created_at"]}


@app.post("/api/messages/check")
def check_message(body: CheckIn, user: dict = Depends(current_user)):
    if not check_limiter.allow(str(user["id"])):
        raise HTTPException(429, "Too many checks. Wait a minute.")
    res = detector.classify(body.text, user["level"])
    item = {"id": None, "sender": body.sender.strip() or "Unknown", "text": body.text, "is_scam": res.is_scam,
            "probability": res.probability, "scam_type": res.scam_type, "confidence": res.confidence,
            "cues": res.cues, "engine": res.engine, "feedback": None, "created_at": time.time()}
    if user["store_history"]:
        with db.tx() as conn:
            cur = conn.execute(
                "INSERT INTO messages(user_id, sender, body, is_scam, probability, scam_type, confidence, cues_json, "
                "engine, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (user["id"], item["sender"], body.text, int(res.is_scam), res.probability, res.scam_type,
                 res.confidence, json.dumps(res.cues), res.engine, item["created_at"]))
            item["id"] = cur.lastrowid
    return item


@app.get("/api/messages")
def list_messages(filter: str = "all", user: dict = Depends(current_user)):
    q = "SELECT * FROM messages WHERE user_id = ?"
    if filter == "warn":
        q += " AND is_scam = 1"
    elif filter == "safe":
        q += " AND is_scam = 0"
    with db.tx() as conn:
        rows = conn.execute(q + " ORDER BY created_at DESC LIMIT 200", (user["id"],)).fetchall()
        counts = conn.execute("SELECT COUNT(*) n, COALESCE(SUM(is_scam),0) s FROM messages WHERE user_id = ?",
                              (user["id"],)).fetchone()
    return {"items": [_row_to_msg(r) for r in rows],
            "counts": {"all": counts["n"], "warn": counts["s"], "safe": counts["n"] - counts["s"]}}


def _own_message(conn, msg_id: int, user_id: int):
    row = conn.execute("SELECT * FROM messages WHERE id = ? AND user_id = ?", (msg_id, user_id)).fetchone()
    if not row:
        raise HTTPException(404, "Message not found.")
    return row


@app.get("/api/messages/{msg_id}")
def get_message(msg_id: int, user: dict = Depends(current_user)):
    with db.tx() as conn:
        return _row_to_msg(_own_message(conn, msg_id, user["id"]))


@app.post("/api/messages/{msg_id}/feedback")
def feedback(msg_id: int, body: FeedbackIn, user: dict = Depends(current_user)):
    with db.tx() as conn:
        _own_message(conn, msg_id, user["id"])
        conn.execute("UPDATE messages SET feedback = ? WHERE id = ? AND user_id = ?", (body.verdict, msg_id, user["id"]))
    return {"ok": True}


@app.delete("/api/messages/{msg_id}")
def delete_message(msg_id: int, user: dict = Depends(current_user)):
    with db.tx() as conn:
        _own_message(conn, msg_id, user["id"])
        conn.execute("DELETE FROM messages WHERE id = ? AND user_id = ?", (msg_id, user["id"]))
    return {"ok": True}


# ---------------- settings & account ----------------
@app.put("/api/settings")
def update_settings(body: SettingsIn, user: dict = Depends(current_user)):
    with db.tx() as conn:
        conn.execute("UPDATE users SET level = ?, store_history = ? WHERE id = ?",
                     (body.level, int(body.store_history), user["id"]))
        if not body.store_history:
            conn.execute("DELETE FROM messages WHERE user_id = ?", (user["id"],))
    return {"ok": True}


@app.post("/api/account/delete")
def delete_account(body: DeleteAccountIn, request: Request, response: Response, user: dict = Depends(current_user)):
    with db.tx() as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user["id"],)).fetchone()
        if not check_password(body.password, row["password_hash"]):
            raise HTTPException(401, "Password is incorrect.")
        conn.execute("DELETE FROM users WHERE id = ?", (user["id"],))  # sessions and messages cascade
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@app.get("/api/model")
def model_info(user: dict = Depends(current_user)):
    engine = "model" if os.environ.get("SATARK_MODEL_DIR") else "demo-rules"
    return {"engine": engine, "paper": PAPER_METRICS}


# ---------------- frontend ----------------
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
def index():
    return FileResponse(os.path.join(STATIC, "index.html"))
