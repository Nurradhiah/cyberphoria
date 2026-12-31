from src.parser import parse_eml
from src.header_analysis import analyze_headers
import json

with open("samples/test_legit.eml", "rb") as f:
    parsed = parse_eml(f.read())

result = analyze_headers(parsed)
print(json.dumps(result, indent=2))