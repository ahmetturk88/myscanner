# models/url_judgement.py
"""The URL judge's shadow verdict on a sample of link scans: recorded, never shown to the person who scanned.

Only what is needed to compare the judge with the scanner: the scan it belongs to (the address stays on the scan
and goes with it), both verdicts, what kind of page the judge saw and the brand it says the page imitates.
"""
from datetime import datetime, timezone
from extensions import db


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class UrlJudgement(db.Model):
    __tablename__ = 'url_judgement'

    id              = db.Column(db.Integer, primary_key=True)
    scan_id         = db.Column(db.Integer, nullable=False, unique=True, index=True)
    created_at      = db.Column(db.DateTime, nullable=False, default=_now, index=True)
    scanner_verdict = db.Column(db.String(20), nullable=False)
    ai_verdict      = db.Column(db.String(20), nullable=False)   # malicious / suspicious / harmless / unsure
    kind            = db.Column(db.String(20), nullable=False, default='other')
    brand           = db.Column(db.String(80), nullable=True)
    reasons         = db.Column(db.Text, nullable=False, default='[]')  # JSON list of short sentences
    provider        = db.Column(db.String(20), nullable=False, default='')
