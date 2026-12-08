# models/yara_hit.py
"""A file that YARA Forge rules matched, in shadow mode (services/yara_forge.py).

Only what is needed to judge the rules: their names and score, the file's type and SHA-256 (to look it up in malware
libraries) and the scanner's own verdict. No account, no file name and no file.
"""
from datetime import datetime, timezone
from extensions import db


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class YaraHit(db.Model):
    __tablename__ = 'yara_hit'

    id              = db.Column(db.Integer, primary_key=True)
    created_at      = db.Column(db.DateTime, nullable=False, default=_now, index=True)
    sha256          = db.Column(db.String(64), nullable=False)
    file_type       = db.Column(db.String(20), nullable=False)
    scanner_verdict = db.Column(db.String(20), nullable=False)
    rules           = db.Column(db.Text, nullable=False)        # JSON: [{'rule', 'score', 'description', 'author'}]
    top_score       = db.Column(db.Integer, nullable=False, default=0)
