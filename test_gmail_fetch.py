from src.gmail_client import get_service, fetch_recent_raw
from src.parser import parse_eml

service = get_service()
for gid, raw in fetch_recent_raw(service, max_results=3):
    p = parse_eml(raw)
    print(gid, "|", p["from"], "|", p["subject"], "| urls:", len(p["urls"]))