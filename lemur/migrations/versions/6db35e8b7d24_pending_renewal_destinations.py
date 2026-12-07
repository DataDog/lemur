"""Keep renewal delivery targets until their uploads succeed."""

from alembic import op
import sqlalchemy as sa

revision = "6db35e8b7d24"
down_revision = "b7c8d9e0f1a2"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "certificate_pending_destination_associations",
        sa.Column("certificate_id", sa.Integer(), nullable=False),
        sa.Column("destination_id", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(
            ["certificate_id"], ["certificates.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["destination_id"], ["destinations.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("certificate_id", "destination_id"),
    )


def downgrade():
    op.drop_table("certificate_pending_destination_associations")
