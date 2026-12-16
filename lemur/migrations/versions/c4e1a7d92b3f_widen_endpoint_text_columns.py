"""Store endpoint name, dnsname and association path as text

Endpoint names and association paths can hold full Vault paths, which do not fit
reliably in varchar(128) / varchar(256). In PostgreSQL, widening varchar to text is a
catalog-only change (no table rewrite). No index covers these columns.

Revision ID: c4e1a7d92b3f
Revises: b7c8d9e0f1a2
Create Date: 2026-12-16

"""

# revision identifiers, used by Alembic.
revision = "c4e1a7d92b3f"
down_revision = "b7c8d9e0f1a2"

import sqlalchemy as sa
from alembic import op


def upgrade():
    op.alter_column("endpoints", "name", type_=sa.Text(), existing_type=sa.String(128))
    op.alter_column("endpoints", "dnsname", type_=sa.Text(), existing_type=sa.String(256))
    op.alter_column("endpoints_certificates", "path", type_=sa.Text(), existing_type=sa.String(256))


def downgrade():
    # Fails if any stored value is longer than the old limit.
    op.alter_column("endpoints_certificates", "path", type_=sa.String(256), existing_type=sa.Text())
    op.alter_column("endpoints", "dnsname", type_=sa.String(256), existing_type=sa.Text())
    op.alter_column("endpoints", "name", type_=sa.String(128), existing_type=sa.Text())
