"""Saved file reports keep no photo location, serial number or server path (file-evidence-v7).

Before this, a photo's GPS position could be copied into a saved file report. Only the fact that
a location was there is kept. Self-contained on purpose: it must not change when the app does.
"""
import json
import re

from alembic import op
import sqlalchemy as sa

revision = 'c5e1a7d3b9f2'
down_revision = 'a4d8e2f1c6b9'
branch_labels = None
depends_on = None

PRIVATE = re.compile(r'^GPS|latitude|longitude|altitude|location|^(city|country|country-?code|state|province|sub-?location)$|serial', re.I)
SERVER_FILE_FIELDS = {'SourceFile', 'Directory', 'FileName', 'FilePermissions', 'FileModifyDate', 'FileAccessDate', 'FileInodeChangeDate'}


def scrub(report):
    changed = False
    meta = report.get('metadata') if isinstance(report.get('metadata'), dict) else None
    exif = report.get('exiftool_data') if isinstance(report.get('exiftool_data'), dict) else None
    located = False
    if meta is not None:
        if 'gps_data' in meta:
            located = located or bool(meta['gps_data'])
            del meta['gps_data']
            changed = True
        if isinstance(meta.get('exif_data'), dict):
            kept = {k: v for k, v in meta['exif_data'].items() if not PRIVATE.search(str(k))}
            changed = changed or len(kept) != len(meta['exif_data'])
            meta['exif_data'] = kept
    if exif is not None and isinstance(exif.get('data'), dict):
        located = located or any(str(k).upper().startswith('GPS') for k in exif['data'])
        kept = {k: v for k, v in exif['data'].items() if k not in SERVER_FILE_FIELDS and not PRIVATE.search(str(k))}
        changed = changed or len(kept) != len(exif['data'])
        exif['data'] = kept
    if located and meta is not None:
        meta['has_location'] = True
    return changed


def upgrade():
    bind = op.get_bind()
    if not sa.inspect(bind).has_table('saved_report'):
        return
    table = sa.table('saved_report', sa.column('id', sa.Integer), sa.column('kind', sa.String), sa.column('result', sa.Text))
    rows = bind.execute(sa.select(table.c.id, table.c.result).where(table.c.kind == 'file', table.c.result.isnot(None))).fetchall()
    for row_id, text in rows:
        try:
            report = json.loads(text)
        except (TypeError, ValueError):
            continue
        if isinstance(report, dict) and scrub(report):
            bind.execute(table.update().where(table.c.id == row_id).values(result=json.dumps(report, ensure_ascii=False, default=str)))


def downgrade():
    pass  # a removed location is not put back
