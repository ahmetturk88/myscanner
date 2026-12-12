# models/share_link.py
"""A public link to one finished report, made only when its owner asks.

Only a SHA-256 hash of the link's random token is stored. The report is a frozen copy of what the owner saw,
cut down to the verdict, its reasons and checks, and the host name: no full address, no account details.
"""
from datetime import datetime, timezone
from extensions import db


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class ShareLink(db.Model):
    __tablename__ = 'share_link'

    id         = db.Column(db.Integer, primary_key=True)
    user_id    = db.Column(db.Integer, db.ForeignKey('user.id', ondelete='CASCADE'), nullable=False, index=True)
    token_hash = db.Column(db.String(64), nullable=False, unique=True)
    source_key = db.Column(db.String(64), nullable=False, index=True)  # hash of 'scan:<id>' or 'saved:<id>': one live link per report
    kind       = db.Column(db.String(10), nullable=False)               # url, domain, ip
    host       = db.Column(db.String(255), nullable=False)
    snapshot   = db.Column(db.Text, nullable=False)                     # the cut-down report, JSON, in English
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    revoked_at = db.Column(db.DateTime, nullable=True)
