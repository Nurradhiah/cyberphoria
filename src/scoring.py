# Free email providers: passing SPF/DKIM there does not make a sender trustworthy
FREE_MAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "yahoo.com", "icloud.com", "proton.me", "protonmail.com",
}

# URL flags that are too minor to block the BERT score reduction
MINOR_URL_FLAGS = ("long",)


def hybrid_score(bert_prob, header_score=None, w_bert=0.6, w_header=0.4,
                 high=0.7, medium=0.4):
    # pasted text has no headers, so fall back to content only
    if header_score is None:
        final = bert_prob
    else:
        final = w_bert * bert_prob + w_header * header_score

    if final >= high:
        level = "High"
    elif final >= medium:
        level = "Medium"
    else:
        level = "Low"
    return {"final_score": round(final, 2), "risk_level": level}


def _auth_value(header, name):
    """Read an authentication result from the checks, e.g. detail 'spf=pass' -> 'pass'."""
    for c in header["checks"]:
        if c["check"] == name:
            return str(c["detail"]).split("=")[-1].strip().lower()
    return "none"


def _serious_url_flags(urls):
    """Return the serious link flags (ignores minor ones such as 'Very long URL')."""
    serious = []
    for u in (urls or []):
        for f in u.get("flags", []):
            if not any(m in f.lower() for m in MINOR_URL_FLAGS):
                serious.append(f)
    return serious


def context_factor(header, sender_domain, urls=None, reduce_to=0.5):
    """Return (factor, note). A factor below 1 means the BERT score is trusted less.

    The factor is reduced only when the sender is authenticated, no header check
    was triggered, no serious link flag was found, and the sender is not a free
    email provider.
    """
    if not header or not sender_domain:
        return 1.0, None
    if sender_domain in FREE_MAIL:
        return 1.0, None
    if header.get("header_score", 0) > 0:
        return 1.0, None
    if _serious_url_flags(urls):
        return 1.0, None

    spf = _auth_value(header, "SPF")
    dkim = _auth_value(header, "DKIM")
    dmarc = _auth_value(header, "DMARC")
    authenticated = dmarc == "pass" or (spf == "pass" and dkim == "pass")
    if not authenticated:
        return 1.0, None

    return reduce_to, (
        f"Sender {sender_domain} is authenticated (SPF/DKIM/DMARC pass) and no "
        f"header or link red flags were found, so the content score was reduced"
    )


def build_reasons(bert_prob, header=None, note=None):
    reasons = []
    if bert_prob >= 0.7:
        reasons.append(f"Email content strongly resembles phishing (BERT {bert_prob:.0%})")
    elif bert_prob >= 0.4:
        reasons.append(f"Email content is somewhat suspicious (BERT {bert_prob:.0%})")
    if header:
        for c in header["checks"]:
            if c["triggered"]:
                reasons.append(f"{c['check']}: {c['detail']}")
    if note:
        reasons.append(note)
    if not reasons:
        reasons.append("No suspicious indicators found")
    return reasons