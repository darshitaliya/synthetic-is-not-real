# Satark: scam-message checker (research prototype)

Satark is a small web app that shows how the paper's findings could be put in front of users. A user creates an account, pastes a text message, and gets a warning, the likely scam type and the reasons behind it. The app also reports the model's measured accuracy.

> **Status.** This is a research prototype. It has **not** been tested with users. By default it runs a **demo rule engine**, which is **not** the model evaluated in the paper and whose accuracy has not been measured. To use the paper's model, train XLM-R on real messages with the notebook and point `SATARK_MODEL_DIR` at the saved model.

| Register | Inbox | Warning with reasons | Accuracy | Settings |
| --- | --- | --- | --- | --- |
| ![](docs/screenshots/register.png) | ![](docs/screenshots/inbox.png) | ![](docs/screenshots/detail.png) | ![](docs/screenshots/model.png) | ![](docs/screenshots/settings.png) |

## Run it

```bash
cd app
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
export SATARK_COOKIE_SECURE=0                           # only for local http testing
uvicorn satark.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000, create an account and paste a message. In production, serve it over HTTPS and keep `SATARK_COOKIE_SECURE=1` (the default). See `.env.example` for all settings.

Run the tests:

```bash
cd app && pytest -q        # 26 tests: auth workflow, security controls, messages, detector
```

## Workflow

1. **Register**: name, e-mail and password (at least 10 characters, letters and numbers, common passwords refused).
2. **Log in**: a session cookie is issued; five wrong passwords lock the account for 15 minutes.
3. **Check a message**: the server classifies it, highlights the cues and, if history is on, saves it.
4. **Review**: open a message to see the verdict, confidence and reasons; mark it as scam (report) or safe, or delete it.
5. **Accuracy**: see the paper's results for the real-trained model, and which engine the app is running.
6. **Settings**: choose the warning level, turn history off (deletes saved messages), log out or delete the account.

## Security

| Area | What the app does |
| --- | --- |
| Passwords | bcrypt with a per-password salt (cost 12); minimum length, letters + numbers, common-password list; 72-byte bcrypt limit enforced |
| Sessions | random 256-bit token; only its SHA-256 hash is stored; cookie is `HttpOnly`, `SameSite=Strict`, `Secure` by default; 12-hour expiry; logout deletes the session server-side |
| Brute force | per-IP rate limits on login and registration; account lockout after 5 failed logins; same error and similar timing for unknown e-mails and wrong passwords |
| CSRF | `SameSite=Strict` cookie, a required `X-Requested-With` header and an `Origin` check on every state-changing request |
| Injection | every SQL query uses bound parameters; the frontend inserts text with `textContent` only, never `innerHTML` |
| Headers | strict Content-Security-Policy (self only, no inline script), `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, HSTS when Secure is on, `Cache-Control: no-store` |
| Access control | every message query is scoped to the logged-in user; another user's message returns 404 |
| Input limits | messages up to 2,000 characters; request bodies up to 16 kB; validated fields and enums |
| Privacy | history can be turned off; account deletion removes the user, sessions and messages (password required) |
| API surface | automatic API docs are switched off |

Limits: the rate limiter lives in memory (use Redis or similar with several workers), and there is no e-mail verification or password reset, which a public deployment would need.

## API

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/auth/register` | create account and log in |
| POST | `/api/auth/login` | log in |
| POST | `/api/auth/logout` | log out |
| GET | `/api/me` | current user and settings |
| POST | `/api/messages/check` | classify a message `{sender, text}` |
| GET | `/api/messages?filter=all\|warn\|safe` | history and counts |
| GET / DELETE | `/api/messages/{id}` | open or delete one message |
| POST | `/api/messages/{id}/feedback` | `{verdict: "scam" \| "safe"}` |
| PUT | `/api/settings` | `{level: strict\|balanced\|relaxed, store_history}` |
| POST | `/api/account/delete` | `{password}` |
| GET | `/api/model` | engine in use and the paper's results |

State-changing calls need the header `X-Requested-With: satark`.

## Detection engines

- **Trained model** (`SATARK_MODEL_DIR`): any Hugging Face text-classification model with a `scam`/`LABEL_1` output, for example XLM-R fine-tuned on real messages as in the paper.
- **Demo rules** (default): weighted cues such as links, urgency words (including *turant*, *jaldi*), money and UPI requests, "new number", account threats, KYC updates, OTP requests, prizes, parcels, job or loan offers and police threats. An OTP *notice* that says "do not share" is not flagged.

Warning levels map to thresholds on the scam probability: strict 0.35, balanced 0.5, relaxed 0.7. Only the balanced setting corresponds to the paper's evaluation.

## Layout

```
app/
  satark/main.py        routes, sessions, CSRF and header middleware
  satark/security.py    password rules, bcrypt, tokens, rate limiter, headers
  satark/db.py          SQLite schema (users, sessions, messages)
  satark/detector.py    demo rule engine and optional trained model
  satark/static/        frontend (HTML, CSS, JavaScript; no external requests)
  tests/test_app.py     pytest suite
```
