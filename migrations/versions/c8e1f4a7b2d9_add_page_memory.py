"""Malicious page memory in shadow mode: fingerprints of confirmed malicious pages, and later scans that matched."""
from alembic import op
import sqlalchemy as sa

revision = 'c8e1f4a7b2d9'
down_revision = 'e4c7b9a2d6f8'
branch_labels = None
depends_on = None


def upgrade():
    tables = sa.inspect(op.get_bind()).get_table_names()
    if 'page_memory' not in tables:
        op.create_table(
            'page_memory',
            sa.Column('id', sa.Integer(), primary_key=True),
            sa.Column('text_print', sa.BigInteger(), nullable=True),
            sa.Column('dom_print', sa.String(16), nullable=True),
            sa.Column('domain', sa.String(253), nullable=False),
            sa.Column('source', sa.String(30), nullable=False),
            sa.Column('hits', sa.Integer(), nullable=False, server_default='1'),
            sa.Column('created_at', sa.DateTime(), nullable=False),
            sa.Column('last_seen', sa.DateTime(), nullable=False),
            sa.Column('retired', sa.String(253), nullable=True),
        )
        op.create_index('ix_page_memory_created_at', 'page_memory', ['created_at'])
        op.create_index('ix_page_memory_last_seen', 'page_memory', ['last_seen'])
    if 'page_memory_match' not in tables:
        op.create_table(
            'page_memory_match',
            sa.Column('id', sa.Integer(), primary_key=True),
            sa.Column('scan_id', sa.Integer(), nullable=False),
            sa.Column('memory_id', sa.Integer(), nullable=False),
            sa.Column('created_at', sa.DateTime(), nullable=False),
            sa.Column('scanner_verdict', sa.String(20), nullable=False),
            sa.Column('how', sa.String(10), nullable=False),
            sa.Column('distance', sa.Integer(), nullable=False),
        )
        op.create_index('ix_page_memory_match_scan_id', 'page_memory_match', ['scan_id'], unique=True)
        op.create_index('ix_page_memory_match_memory_id', 'page_memory_match', ['memory_id'])
        op.create_index('ix_page_memory_match_created_at', 'page_memory_match', ['created_at'])


def downgrade():
    op.drop_table('page_memory_match')
    op.drop_table('page_memory')
