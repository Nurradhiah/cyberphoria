import hashlib
import re
from urllib.parse import urlparse

from rapidfuzz import fuzz

from src.header_analysis import TRUSTED_DOMAINS, _extract

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly",
              "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at"}


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def defang_host(value: str) -> str:
    """1.2.3.4 -> 1[.]2[.]3[.]4 so it cannot be clicked by accident."""
    return value.replace(".", "[.]")


def defang_url(url: str) -> str:
    """http://evil.com -> hxxp://evil[.]com"""
    return re.sub(r"^http", "hxxp", url, flags=re.I).replace(".", "[.]")


def analyze_url(url: str) -> list:
    flags = []
    try:
        p = urlparse(url)
        host = (p.hostname or "").lower()
    except ValueError:
        return ["Malformed URL"]

    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        flags.append("Uses an IP address instead of a domain name")

    domain = _extract(host).registered_domain.lower() if host else ""
    if domain in SHORTENERS:
        flags.append("URL shortener hides the real destination")
    if "@" in p.netloc:
        flags.append("Contains '@' (can hide the real destination)")
    if "xn--" in host:
        flags.append("Punycode domain (possible lookalike characters)")
    if len(url) > 100:
        flags.append("Very long URL")
    if p.scheme == "http":
        flags.append("Not encrypted (HTTP)")
    if domain:
        for trusted in TRUSTED_DOMAINS:
            if domain != trusted and fuzz.ratio(domain, trusted) >= 80:
                flags.append(f"Lookalike of trusted domain {trusted}")
                break
    return flags


def analyze_urls(urls: list) -> list:
    return [{"url": u, "defanged": defang_url(u), "flags": analyze_url(u)}
            for u in urls]