"""Scam detection for Satark.

Two engines are supported:

* ``model``: a fine-tuned text classifier (for example the XLM-R model trained on
  real messages in the paper), loaded from the folder in ``SATARK_MODEL_DIR``.
* ``demo-rules``: a transparent rule-based detector used when no model is
  configured. It exists so the app can be run and tested without a GPU. It is
  NOT the model evaluated in the paper and its accuracy has not been measured.

Both engines return the same cue list, so every warning can be explained.
"""
from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass, field

# Each cue: id, short title, plain explanation, weight, patterns (case-insensitive).
CUES = [
    ("link", "Link in the message", "Asks you to open a web link, a common way to steal details.", 1.6,
     [r"https?://", r"\bwww\.", r"\b[\w-]+\.(?:example|xyz|top|click|link|info|online|site|in|com)/?\S*"]),
    ("urgency", "Urgency", "Pushes you to act before you can check.", 1.0,
     [r"\burgent", r"\bimmediately\b", r"\btoday\b", r"\bturant\b", r"\bjaldi\b", r"\babhi\b", r"\bwithin \d+ ?(?:hours?|mins?|minutes?)\b", r"\btonight\b"]),
    ("money", "Money request", "Asks you to send or pay money.", 1.4,
     [r"\bbhej(?:o| do| de)?\b", r"\bsend\b.*\b(?:rs|inr|money|amount)\b", r"\bpay(?:ment)?\b", r"\btransfer\b", r"\bfee\b", r"\bbhar(?:ein|o|na)\b", r"(?:rs\.?|₹|inr)\s?\d"]),
    ("upi", "UPI or payment app", "Mentions UPI, a common route for quick fraud.", 0.6, [r"\bupi\b", r"\bgpay\b", r"\bphonepe\b", r"\bpaytm\b"]),
    ("new_number", "Unknown “new number”", "Someone claims to be family or a friend on a new number.", 1.5,
     [r"\bnew number\b", r"\bnaya number\b", r"\bmera number\b"]),
    ("account_threat", "Account threat", "Says your account, SIM or power will be blocked or suspended.", 1.3,
     [r"\bblock(?:ed)?\b", r"\bsuspend", r"\bdeactivat", r"\bband ho", r"\bdisconnect", r"\bexpir"]),
    ("kyc", "KYC or ID update", "Asks you to update KYC, PAN or Aadhaar through a message.", 1.3, [r"\bkyc\b", r"\bpan\b.*\bupdate", r"\baadhaar\b.*\bupdate"]),
    ("otp_request", "Asks for a code", "Asks you to share an OTP or PIN. Banks never ask for this.", 2.0,
     [r"\b(?:share|send|tell|batao|bhejo)\b.{0,20}\b(?:otp|pin|code)\b", r"\b(?:otp|pin)\b.{0,20}\b(?:share|send|batao|bhejo)\b"]),
    ("prize", "Prize or lottery", "Promises a prize, lottery win or cashback.", 1.3, [r"\blottery\b", r"\bprize\b", r"\bwon\b", r"\bjeet", r"\bcashback\b", r"\breward\b"]),
    ("parcel", "Parcel or customs", "Claims a parcel is held and needs a payment.", 1.0, [r"\bparcel\b", r"\bcustoms\b", r"\bcourier\b"]),
    ("job_loan", "Job or loan offer", "Offers easy jobs, part-time income or instant loans.", 1.0,
     [r"\bpart[- ]time\b", r"\bwork from home\b", r"\binstant loan\b", r"\bloan approved\b", r"\bearn\b.*\bdaily\b"]),
    ("police", "Police or legal threat", "Threatens arrest or legal action, as in ‘digital arrest’ scams.", 1.6,
     [r"\bdigital arrest\b", r"\bpolice\b", r"\bcbi\b", r"\barrest\b", r"\bcourt\b"]),
]
SAFE_CUES = [("dont_share", [r"\bdo not share\b", r"\bdon'?t share\b", r"\bnever share\b"])]

SCAM_TYPES = [  # first match wins
    ("otp_request", "OTP theft"), ("police", "digital arrest"), ("new_number", "fake relative"), ("kyc", "KYC update"),
    ("parcel", "parcel fee"), ("prize", "lottery or prize"), ("job_loan", "job or loan"), ("account_threat", "account threat"),
    ("upi", "UPI payment"), ("link", "suspicious link"),
]

# Decision thresholds on the scam probability for each warning level.
THRESHOLDS = {"strict": 0.35, "balanced": 0.5, "relaxed": 0.7}
MAX_CHARS = 2000


@dataclass
class Result:
    is_scam: bool
    probability: float
    scam_type: str | None
    confidence: str
    cues: list[dict] = field(default_factory=list)
    engine: str = "demo-rules"


def _match(patterns: list[str], text: str) -> list[tuple[int, int]]:
    spans = []
    for p in patterns:
        for m in re.finditer(p, text, flags=re.IGNORECASE):
            spans.append((m.start(), m.end()))
    return spans


def find_cues(text: str) -> list[dict]:
    found = []
    for cid, title, why, weight, pats in CUES:
        spans = _match(pats, text)
        if spans:
            found.append({"id": cid, "title": title, "why": why, "weight": weight, "spans": spans[:5]})
    return found


def _rule_probability(text: str, cues: list[dict]) -> float:
    score = -2.6 + sum(c["weight"] for c in cues)
    for _, pats in SAFE_CUES:
        if _match(pats, text) and not any(c["id"] == "otp_request" for c in cues):
            score -= 2.5
    return 1.0 / (1.0 + math.exp(-score))


class _ModelEngine:
    """Wraps a fine-tuned Hugging Face classifier; loaded lazily."""

    def __init__(self, path: str):
        from transformers import pipeline  # imported only when a model is configured
        self.pipe = pipeline("text-classification", model=path, tokenizer=path, truncation=True, max_length=128)

    def probability(self, text: str) -> float:
        out = self.pipe(text, top_k=None)
        scores = {str(o["label"]).lower(): float(o["score"]) for o in out}
        for key in ("scam", "label_1", "1", "spam"):
            if key in scores:
                return scores[key]
        raise ValueError(f"Cannot find the scam label in model output: {sorted(scores)}")


_engine = None


def _get_engine():
    global _engine
    path = os.environ.get("SATARK_MODEL_DIR")
    if path and _engine is None:
        _engine = _ModelEngine(path)
    return _engine


def classify(text: str, level: str = "balanced") -> Result:
    text = (text or "")[:MAX_CHARS]
    cues = find_cues(text)
    engine = _get_engine()
    if engine is not None:
        prob, name = engine.probability(text), "model"
    else:
        prob, name = _rule_probability(text, cues), "demo-rules"
    is_scam = prob >= THRESHOLDS.get(level, THRESHOLDS["balanced"])
    scam_type = None
    if is_scam:
        ids = {c["id"] for c in cues}
        scam_type = next((label for cid, label in SCAM_TYPES if cid in ids), "other")
    conf = "high" if abs(prob - 0.5) >= 0.35 else "medium" if abs(prob - 0.5) >= 0.15 else "low"
    for c in cues:
        c.pop("weight", None)
    return Result(is_scam, round(prob, 3), scam_type, conf, cues if is_scam else [], name)
