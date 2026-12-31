import os
import sys

import requests
from dotenv import load_dotenv

load_dotenv()
with open(sys.argv[1], "rb") as f:
    raw = f.read()

r = requests.post(
    "http://127.0.0.1:8000/scan",
    data=raw,
    headers={"X-API-Key": os.getenv("API_KEY", ""),
             "Content-Type": "message/rfc822"},
)
print(r.status_code)
print(r.text)