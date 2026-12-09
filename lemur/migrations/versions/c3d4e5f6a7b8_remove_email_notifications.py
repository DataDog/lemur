"""Remove email notifications

The email notification plugin was removed in favor of the daily Slack digest.
Notifications still pointing at it would fail to load their plugin, so they and
their certificate and pending certificate associations are deleted.

Revision ID: c3d4e5f6a7b8
Revises: b7c8d9e0f1a2
Create Date: 2026-12-09

"""

# revision identifiers, used by Alembic.
revision = "c3d4e5f6a7b8"
down_revision = "b7c8d9e0f1a2"

from alembic import op

EMAIL_NOTIFICATIONS = "SELECT id FROM notifications WHERE plugin_name = 'email-notification'"


def upgrade():
    op.execute(
        f"DELETE FROM certificate_notification_associations WHERE notification_id IN ({EMAIL_NOTIFICATIONS})"
    )
    op.execute(
        f"DELETE FROM pending_cert_notification_associations WHERE notification_id IN ({EMAIL_NOTIFICATIONS})"
    )
    op.execute("DELETE FROM notifications WHERE plugin_name = 'email-notification'")


def downgrade():
    # The deleted rows only configured email delivery, which no longer exists.
    pass
