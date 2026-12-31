import email
import re
import html
from email import policy

URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.I)


def extract_urls(text: str, limit: int = 30) -> list:
    urls = []
    for u in URL_RE.findall(text or ""):
        u = u.rstrip(".,;:")
        if u and u not in urls:
            urls.append(u)
    return urls[:limit]


def _strip_html(text):
    text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", text)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def parse_eml(file_bytes: bytes) -> dict:
    msg = email.message_from_bytes(file_bytes, policy=policy.default)

    body = ""
    part = msg.get_body(preferencelist=("plain", "html"))
    if part is not None:
        body = part.get_content()
        if part.get_content_type() == "text/html":
            body = _strip_html(body)

    # collect links from every text part (including href values in HTML)
    raw_text = ""
    for p in msg.walk():
        if p.get_content_type() in ("text/plain", "text/html"):
            try:
                raw_text += " " + p.get_content()
            except Exception:
                pass

    return {
        "subject": str(msg.get("Subject", "")),
        "message_id": str(msg.get("Message-ID", "")),
        "from": str(msg.get("From", "")),
        "return_path": str(msg.get("Return-Path", "")),
        "reply_to": str(msg.get("Reply-To", "")),
        "received": [str(r) for r in msg.get_all("Received", [])],
        "auth_results": str(msg.get("Authentication-Results", "")),
        "received_spf": str(msg.get("Received-SPF", "")),
        "body": body.strip(),
        "urls": extract_urls(raw_text),
    }