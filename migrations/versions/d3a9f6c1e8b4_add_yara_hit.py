"""YARA Forge rules in shadow mode: files they matched, kept for review only."""
from alembic import op
import sqlalchemy as sa

revision = 'd3a9f6c1e8b4'
down_revision = 'c8e1f4a7b2d9'
branch_labels = None
depends_on = None


def upgrade():
    if 'yara_hit' in sa.inspect(op.get_bind()).get_table_names():
        return
    op.create_table(
        'yara_hit',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('sha256', sa.String(64), nullable=False),
        sa.Column('file_type', sa.String(20), nullable=False),
        sa.Column('scanner_verdict', sa.String(20), nullable=False),
        sa.Column('rules', sa.Text(), nullable=False),
        sa.Column('top_score', sa.Integer(), nullable=False, server_default='0'),
    )
    op.create_index('ix_yara_hit_created_at', 'yara_hit', ['created_at'])


def downgrade():
    op.drop_index('ix_yara_hit_created_at', table_name='yara_hit')
    op.drop_table('yara_hit')
