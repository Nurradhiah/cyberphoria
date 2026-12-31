import sys
import requests

URL = "https://cyberphoria-api-dhia-b4frbwfgapdua0ag.koreacentral-01.azurewebsites.net/scan"

# API key dibaca daripada fail (bukan ditulis dalam kod)
with open(r"C:\Users\nurra\cyberphoria_api_key.txt") as f:
    key = f.read().strip()

if len(sys.argv) < 2:
    print("Guna: python test_azure.py samples\\nama_email.eml")
    sys.exit(1)

with open(sys.argv[1], "rb") as f:
    raw = f.read()

r = requests.post(URL, data=raw, headers={"X-API-Key": key}, timeout=180)
print("Status:", r.status_code)
print(r.text[:1000])