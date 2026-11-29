# models/saved_report.py
"""A finished check from any tool other than the link and website scanners (they keep their own Scan rows).

The report is kept as the tool returned it, so it reopens exactly as it was (signed receipts are dropped and made
afresh when it is opened). Password checks are never saved; a message check keeps its verdict and reasons, never the message.
"""
from datetime import datetime, timezone
from extensions import db


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class SavedReport(db.Model):
    __tablename__ = 'saved_report'
    __table_args__ = (db.UniqueConstraint('user_id', 'source_key', name='uq_saved_report_source'),)

    id         = db.Column(db.Integer, primary_key=True)
    user_id    = db.Column(db.Integer, db.ForeignKey('user.id', ondelete='CASCADE'), nullable=False, index=True)
    kind       = db.Column(db.String(20), nullable=False)    # email, ip, domain, qr, ssl, file, site, subdomains, subdomain, message
    target     = db.Column(db.String(300), nullable=False, default='')
    tone       = db.Column(db.String(10), nullable=False, default='unknown')  # danger / caution / safe / unknown / info
    created_at = db.Column(db.DateTime, nullable=False, default=_now, index=True)
    plain      = db.Column(db.Text, nullable=False)          # the plain-language result, JSON
    source_key = db.Column(db.String(64), nullable=True)     # the same check saved again replaces its row
    result     = db.Column(db.Text, nullable=True)           # the whole report as the tool returned it, JSON (no receipts)
