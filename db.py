from datetime import datetime
from sqlalchemy import create_engine, Column, Integer, String, Float, Boolean, DateTime
from sqlalchemy.orm import declarative_base

# Nanti bila deploy, tukar ke: "mysql+pymysql://user:password@host/cyberphoria"
engine = create_engine("sqlite:///cyberphoria.db")
Base = declarative_base()

class Scan(Base):
    __tablename__ = "scans"
    scan_id = Column(Integer, primary_key=True)
    source = Column(String(10), default="upload")          # upload / gmail
    sender = Column(String(255))
    sender_domain = Column(String(255))
    subject = Column(String(500))
    verdict = Column(String(12))                            # Phishing / Legitimate
    confidence = Column(Float)
    flagged = Column(Boolean, default=False)
    review_status = Column(String(20), default="pending")   # pending / confirmed / safe
    created_at = Column(DateTime, default=datetime.utcnow)

Base.metadata.create_all(engine)