import random
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from core.db import engine, Scan

domains_bad = ["secure-paypa1.com", "bank-verify.net", "uitm-portal.co",
               "dhl-track.info", "m1crosoft-support.com"]
domains_ok = ["gmail.com", "uitm.edu.my", "linkedin.com",
              "github.com", "shopee.com.my"]

with Session(engine) as s:
    for _ in range(300):
        phishing = random.random() < 0.35
        dom = random.choice(domains_bad if phishing else domains_ok)
        conf = random.uniform(0.70, 0.99) if phishing else random.uniform(0.80, 0.99)
        s.add(Scan(
            source=random.choice(["upload", "gmail"]),
            sender=f"user@{dom}",
            sender_domain=dom,
            subject="Demo email",
            verdict="Phishing" if phishing else "Legitimate",
            confidence=conf,
            flagged=phishing and conf >= 0.70,
            review_status=random.choice(["pending", "confirmed", "safe"]) if phishing else "pending",
            created_at=datetime.utcnow() - timedelta(days=random.randint(0, 29),
                                                     hours=random.randint(0, 23)),
        ))
    s.commit()
print("Done: 300 demo scans added")