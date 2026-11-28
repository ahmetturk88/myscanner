"""Saved reports for every tool, not only the link and website scanners."""
from alembic import op
import sqlalchemy as sa

revision = 'c3e7a1f9d2b4'
down_revision = 'b6f2c9d4e8a1'
branch_labels = None
depends_on = None


def upgrade():
    if 'saved_report' in sa.inspect(op.get_bind()).get_table_names():
        return
    op.create_table(
        'saved_report',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('user.id', ondelete='CASCADE'), nullable=False),
        sa.Column('kind', sa.String(20), nullable=False),
        sa.Column('target', sa.String(300), nullable=False, server_default=''),
        sa.Column('tone', sa.String(10), nullable=False, server_default='unknown'),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('plain', sa.Text(), nullable=False),
        sa.Column('source_key', sa.String(64), nullable=True),
        sa.UniqueConstraint('user_id', 'source_key', name='uq_saved_report_source'),
    )
    op.create_index('ix_saved_report_user_id', 'saved_report', ['user_id'])
    op.create_index('ix_saved_report_created_at', 'saved_report', ['created_at'])


def downgrade():
    op.drop_index('ix_saved_report_created_at', table_name='saved_report')
    op.drop_index('ix_saved_report_user_id', table_name='saved_report')
    op.drop_table('saved_report')
