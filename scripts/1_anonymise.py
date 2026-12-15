"""
Step 1: remove personal details from raw messages BEFORE anyone labels them.

    python 1_anonymise.py --inp raw_messages.csv --out anonymised.csv

Input CSV needs a column `text`. Every other column is kept.
Adds `has_link` (1 if the message had a URL) and `lookalike_domain` (1 if the URL
looks like a fake bank/government domain), because these matter for detection.

After running, a second person MUST read every message to catch anything missed
(names especially: automatic name removal is not reliable).
"""
import argparse
import re

import pandas as pd

PATTERNS = [
    ("<URL>", r"(https?://\S+|www\.\S+|\b[\w-]+\.(?:com|in|co|net|org|xyz|top|info|link|ly|me|online|site)\b\S*)"),
    ("<EMAIL>", r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"),
    ("<UPI_ID>", r"\b[\w.-]{2,}@(?:ok\w+|ybl|paytm|upi|ibl|axl|apl|sbi|icici|hdfc\w*|axis\w*|kotak|yesbank|[a-z]{2,10})\b"),
    ("<PHONE>", r"(?:\+?91[ -]?)?\b[6-9]\d{4}[ -]?\d{5}\b"),
    ("<CARD_OR_ACCOUNT>", r"\b(?:\d[ -]?){11,19}\b"),
    ("<MASKED_ACCOUNT>", r"\b(?:a/c|ac|acct|account)\s*(?:no\.?)?\s*[xX*]+\d{3,4}\b"),
    ("<OTP>", r"(?i)\b\d{4,8}\b(?=.{0,30}(?:\botp\b|\bcode\b|पासवर्ड|ओटीपी))"),
    ("<AMOUNT>", r"(?:Rs\.?|INR|₹)\s?[\d,]+(?:\.\d+)?"),
    ("<NUMBER>", r"\b\d{5,}\b"),
]

LOOKALIKE = re.compile(
    r"(sbi|hdfc|icici|axis|kotak|paytm|phonepe|gpay|npci|uidai|aadhaar|incometax|epfo|"
    r"indiapost|bluedart|delhivery|kyc|refund|rbi)[\w-]*\.(?!co\.in\b|gov\.in\b|com\b)",
    re.IGNORECASE,
)


def anonymise(text: str):
    text = str(text)
    urls = re.findall(PATTERNS[0][1], text)
    has_link = int(bool(urls))
    lookalike = int(any(LOOKALIKE.search(u if isinstance(u, str) else u[0]) for u in urls))
    # OTP written after the word, e.g. "Your OTP is 482913"
    text = re.sub(r"(?i)(\b(?:otp|code|ओटीपी)\b\D{0,12}?)\d{4,8}\b", r"\1<OTP>", text)
    for tag, pat in PATTERNS:
        text = re.sub(pat, tag, text)
    return text, has_link, lookalike


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--inp", required=True)
    p.add_argument("--out", required=True)
    a = p.parse_args()
    df = pd.read_csv(a.inp)
    out = df["text"].apply(anonymise)
    df["text"] = [o[0] for o in out]
    df["has_link"] = [o[1] for o in out]
    df["lookalike_domain"] = [o[2] for o in out]
    df.to_csv(a.out, index=False)
    print(f"Anonymised {len(df)} messages -> {a.out}")
    print("Now have a second person check every row for leftover names or details.")


if __name__ == "__main__":
    main()
