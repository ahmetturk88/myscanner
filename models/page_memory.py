# models/page_memory.py
"""Malicious page memory, in shadow mode (services/page_memory.py).

PageMemory: the fingerprints of a page a threat list confirmed as malicious, only numbers (a 64-bit text
fingerprint and a short hash of the page's layout) and the listed site's domain; never its text, never who scanned it.
PageMemoryMatch: a later scan whose page matched one of them while the scanner did not call it malicious. Recorded
for review on /admin/page-memory, never shown to the person who scanned; it goes with its scan.
"""
from datetime import datetime, timezone
from extensions import db


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class PageMemory(db.Model):
    __tablename__ = 'page_memory'

    id         = db.Column(db.Integer, primary_key=True)
    text_print = db.Column(db.BigInteger, nullable=True)     # 64-bit SimHash of the visible words
    dom_print  = db.Column(db.String(16), nullable=True)     # layout: tags and form fields, hashed
    domain     = db.Column(db.String(253), nullable=False)   # the listed site's registrable domain
    source     = db.Column(db.String(30), nullable=False)    # which list confirmed it
    hits       = db.Column(db.Integer, nullable=False, default=1)
    created_at = db.Column(db.DateTime, nullable=False, default=_now, index=True)
    last_seen  = db.Column(db.DateTime, nullable=False, default=_now, index=True)
    retired    = db.Column(db.String(253), nullable=True)    # the long-established site it was also seen on


class PageMemoryMatch(db.Model):
    __tablename__ = 'page_memory_match'

    id              = db.Column(db.Integer, primary_key=True)
    scan_id         = db.Column(db.Integer, nullable=False, unique=True, index=True)
    memory_id       = db.Column(db.Integer, nullable=False, index=True)
    created_at      = db.Column(db.DateTime, nullable=False, default=_now, index=True)
    scanner_verdict = db.Column(db.String(20), nullable=False)
    how             = db.Column(db.String(10), nullable=False)   # 'kit' (layout and text) or 'text'
    distance        = db.Column(db.Integer, nullable=False)      # differing bits of the text fingerprint
