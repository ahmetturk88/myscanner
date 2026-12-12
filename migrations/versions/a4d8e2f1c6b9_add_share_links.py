"""Public report links: hashed tokens and frozen, cut-down reports."""
from alembic import op
import sqlalchemy as sa
revision = 'a4d8e2f1c6b9'
down_revision = 'e7b2c5d9a1f3'
branch_labels = None
depends_on = None


def upgrade():
    if not sa.inspect(op.get_bind()).has_table('share_link'):
        op.create_table('share_link',
            sa.Column('id', sa.Integer, primary_key=True),
            sa.Column('user_id', sa.Integer, sa.ForeignKey('user.id', ondelete='CASCADE'), nullable=False),
            sa.Column('token_hash', sa.String(64), nullable=False),
            sa.Column('source_key', sa.String(64), nullable=False),
            sa.Column('kind', sa.String(10), nullable=False),
            sa.Column('host', sa.String(255), nullable=False),
            sa.Column('snapshot', sa.Text, nullable=False),
            sa.Column('created_at', sa.DateTime, nullable=False),
            sa.Column('expires_at', sa.DateTime, nullable=False),
            sa.Column('revoked_at', sa.DateTime, nullable=True),
            sa.UniqueConstraint('token_hash', name='uq_share_link_token_hash'))
        op.create_index('ix_share_link_user_id', 'share_link', ['user_id'])
        op.create_index('ix_share_link_source_key', 'share_link', ['source_key'])
        op.create_index('ix_share_link_expires_at', 'share_link', ['expires_at'])


def downgrade():
    op.drop_index('ix_share_link_expires_at', table_name='share_link')
    op.drop_index('ix_share_link_source_key', table_name='share_link')
    op.drop_index('ix_share_link_user_id', table_name='share_link')
    op.drop_table('share_link')
