"""Add rotation_groups and certificates.rotation_group_id, backfilled from description tags

Rotation groups used to be a [rotation-group:<name>] tag in certificate descriptions. This
creates one rotation_groups row per distinct tag name and points every tagged certificate at it,
replaced ones included so history is kept. Descriptions are left unchanged: the tag is still read
alongside the table until a later migration stops using it.

Commercial had 169 groups (377 tagged certificates, 338 not replaced) and sandbox none when this
was written.

Revision ID: 74d6c0b001a8
Revises: b7c8d9e0f1a2
Create Date: 2026-12-11

"""

# revision identifiers, used by Alembic.
revision = "74d6c0b001a8"
down_revision = "b7c8d9e0f1a2"

import re

import sqlalchemy as sa
from alembic import op
from sqlalchemy_utils import ArrowType

TAG_PATTERN = re.compile(r"\[rotation-group:([^\[\]\s]+)\]")


def upgrade():
    op.create_table(
        "rotation_groups",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.String(length=1024), nullable=True),
        sa.Column(
            "date_created", ArrowType(), server_default=sa.text("now()"), nullable=False
        ),
        sa.UniqueConstraint("name", name="uq_rotation_groups_name"),
    )
    op.add_column(
        "certificates", sa.Column("rotation_group_id", sa.Integer(), nullable=True)
    )
    op.create_foreign_key(
        "fk_certificates_rotation_group_id",
        "certificates",
        "rotation_groups",
        ["rotation_group_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index(
        "ix_certificates_rotation_group_id", "certificates", ["rotation_group_id"]
    )

    backfill_from_tags(op.get_bind())


def backfill_from_tags(connection):
    tagged = connection.execute(
        sa.text(
            "SELECT id, description FROM certificates "
            "WHERE description LIKE '%[rotation-group:%'"
        )
    ).fetchall()

    members = {}
    for certificate_id, description in tagged:
        match = TAG_PATTERN.search(description or "")
        if match:
            members.setdefault(match.group(1), []).append(certificate_id)

    for name, certificate_ids in sorted(members.items()):
        group_id = connection.execute(
            sa.text("INSERT INTO rotation_groups (name) VALUES (:name) RETURNING id"),
            {"name": name},
        ).scalar()
        connection.execute(
            sa.text(
                "UPDATE certificates SET rotation_group_id = :group_id WHERE id = ANY(:ids)"
            ),
            {"group_id": group_id, "ids": certificate_ids},
        )


def downgrade():
    op.drop_index("ix_certificates_rotation_group_id", table_name="certificates")
    op.drop_constraint(
        "fk_certificates_rotation_group_id", "certificates", type_="foreignkey"
    )
    op.drop_column("certificates", "rotation_group_id")
    op.drop_table("rotation_groups")
