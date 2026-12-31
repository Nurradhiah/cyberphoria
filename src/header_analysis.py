import re
import ipaddress
from email.utils import parseaddr
import tldextract
from rapidfuzz import fuzz

# offline-safe: don't download the public suffix list at runtime
_extract = tldextract.TLDExtract(suffix_list_urls=())

TRUSTED_DOMAINS = ["uitm.edu.my", "paypal.com", "maybank2u.com.my",
                   "google.com", "microsoft.com"]
BRAND_KEYWORDS = ["uitm", "paypal", "maybank", "microsoft", "google"]


def get_domain(address: str) -> str:
    _, addr = parseaddr(address)
    if "@" not in addr:
        return ""
    return _extract(addr.split("@")[1]).registered_domain.lower()


def auth_result(auth_text: str, mechanism: str) -> str:
    m = re.search(rf"{mechanism}=(\w+)", auth_text, re.I)
    return m.group(1).lower() if m else "none"


def origin_ip(received: list):
    # the LAST Received header is the first server that handled the mail
    for header in reversed(received):
        for ip in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", header):
            try:
                if ipaddress.ip_address(ip).is_global:
                    return ip
            except ValueError:
                continue
    return None


def analyze_headers(p: dict) -> dict:
    checks = []

    def add(name, triggered, weight, detail):
        checks.append({"check": name, "triggered": triggered,
                       "weight": weight, "detail": detail})

    auth = p["auth_results"] + " " + p["received_spf"]
    spf, dkim, dmarc = (auth_result(auth, m) for m in ("spf", "dkim", "dmarc"))
    add("SPF", spf in ("fail", "softfail"), 3, f"spf={spf}")
    add("DKIM", dkim == "fail", 2, f"dkim={dkim}")
    add("DMARC", dmarc == "fail", 3, f"dmarc={dmarc}")

    from_dom = get_domain(p["from"])
    rp_dom = get_domain(p["return_path"])
    rt_dom = get_domain(p["reply_to"])
    add("From vs Return-Path mismatch",
        bool(rp_dom) and rp_dom != from_dom, 2,
        f"from={from_dom}, return-path={rp_dom or 'n/a'}")
    add("From vs Reply-To mismatch",
        bool(rt_dom) and rt_dom != from_dom, 2,
        f"from={from_dom}, reply-to={rt_dom or 'n/a'}")

    display, _ = parseaddr(p["from"])
    spoof = (any(k in display.lower() for k in BRAND_KEYWORDS)
             and from_dom not in TRUSTED_DOMAINS)
    add("Display name spoofing", spoof, 3,
        f"display='{display}', domain={from_dom}")

    lookalike = next((t for t in TRUSTED_DOMAINS
                      if from_dom != t and fuzz.ratio(from_dom, t) >= 80), None)
    add("Lookalike domain", lookalike is not None, 3,
        f"{from_dom} resembles {lookalike}" if lookalike else from_dom)

    add("Excessive hops", len(p["received"]) > 8, 1,
        f"{len(p['received'])} Received headers")

    total = sum(c["weight"] for c in checks)
    hit = sum(c["weight"] for c in checks if c["triggered"])
    return {"checks": checks,
            "header_score": round(hit / total, 2),
            "origin_ip": origin_ip(p["received"])}