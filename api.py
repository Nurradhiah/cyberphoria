import hashlib
import hmac
import json
import os
from datetime import datetime

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Request

from src.parser import parse_eml
from src.header_analysis import analyze_headers, get_domain
from src.bert_model import predict
from src.scoring import hybrid_score, build_reasons, context_factor
from src.indicators import sha256_hex, analyze_urls
from src.database import init_db, save_scan, get_scan_by_key

load_dotenv()
init_db()
app = FastAPI(title="CyberPhoria API")

API_KEY = os.getenv("API_KEY", "")
W_BERT, T_HIGH, T_MED = 0.6, 0.7, 0.4   # same defaults as app.py


def _clean(x):
    return None if x is None or x != x else x


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/scan")
async def scan(request: Request, x_api_key: str = Header(default="")):
    if not API_KEY:
        raise HTTPException(status_code=503, detail="API_KEY is not set on the server")
    if not hmac.compare_digest(x_api_key.encode(), API_KEY.encode()):
        raise HTTPException(status_code=401, detail="Invalid API key")

    raw = await request.body()
    if not raw:
        raise HTTPException(status_code=400, detail="Empty body")
    if len(raw) > 5_000_000:
        raise HTTPException(status_code=413, detail="Email too large")

    parsed = parse_eml(raw)
    subject, sender, body = parsed["subject"], parsed["from"], parsed["body"]

    raw_key = parsed.get("message_id") or f"{subject}|{sender}|{body}"
    key = hashlib.sha1(raw_key.encode("utf-8", "ignore")).hexdigest()

    # The same email is never scanned twice
    existing = get_scan_by_key(key)
    if existing:
        urls = json.loads(existing["urls"]) if existing.get("urls") else []
        return {
            "scan_id": existing["id"], "duplicate": True,
            "risk_level": existing["risk_level"],
            "final_score": existing["final_score"],
            "bert_prob": existing["bert_prob"],
            "header_score": _clean(existing["header_score"]),
            "reasons": json.loads(existing["reasons"] or "[]"),
            "sender": existing["sender"], "subject": existing["subject"],
            "urls": urls,
        }

    bert_prob = predict(f"{subject} {body}".strip())
    header = analyze_headers(parsed)
    header_score = header["header_score"] if header else None
    sender_domain = get_domain(sender) if sender else ""
    urls_info = analyze_urls(parsed["urls"])

    # Context-aware: trust BERT less when the sender is authenticated and has no red flags
    factor, note = context_factor(header, sender_domain, urls_info)
    verdict = hybrid_score(bert_prob * factor, header_score,
                           w_bert=W_BERT, w_header=1 - W_BERT,
                           high=T_HIGH, medium=T_MED)

    result = {
        "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "source": "gmail add-on",
        "subject": subject or "(no subject)",
        "sender": sender or "n/a",
        "sender_domain": sender_domain,
        "origin_ip": header["origin_ip"] if header else None,
        "bert_prob": round(bert_prob, 3),
        "header_score": header_score,
        "final_score": verdict["final_score"],
        "risk_level": verdict["risk_level"],
        "reasons": build_reasons(bert_prob, header, note),
        "checks": header["checks"] if header else None,
        "evidence_hash": sha256_hex(raw),
        "urls": urls_info,
        "message_key": key,
    }
    result["id"] = save_scan(result)

    return {
        "scan_id": result["id"], "duplicate": False,
        "risk_level": result["risk_level"],
        "final_score": result["final_score"],
        "bert_prob": result["bert_prob"],
        "header_score": _clean(result["header_score"]),
        "reasons": result["reasons"],
        "sender": result["sender"], "subject": result["subject"],
        "urls": result["urls"],
    }