from datetime import timedelta
from unittest.mock import MagicMock, patch

import arrow
import pytest

from lemur.logs.models import Log
from lemur.tests.factories import (
    AuthorityFactory,
    CertificateFactory,
    EndpointFactory,
    PendingCertificateFactory,
    UserFactory,
)

NOW = arrow.get("2026-12-09T14:00:00+00:00")


def expiring_cert(days, **kwargs):
    cert = CertificateFactory(**kwargs)
    cert.not_after = NOW + timedelta(days=days, hours=1)
    cert.notify = True
    return cert


def digest_text(payload):
    return "\n".join(
        block["text"]["text"]
        for block in payload["blocks"]
        if block.get("text", {}).get("type") == "mrkdwn"
    )


def test_expiring_skips_replaced_far_and_silenced(session):
    from lemur.notifications.digest import get_expiring_certificates

    soon = expiring_cert(5)
    later = expiring_cert(13)
    far = expiring_cert(40)
    silenced = expiring_cert(5)
    silenced.notify = False
    replaced = expiring_cert(5)
    CertificateFactory(replaces=[replaced])
    session.flush()

    expiring = get_expiring_certificates(NOW)

    assert soon in expiring and later in expiring
    assert expiring.index(soon) < expiring.index(later)
    assert far not in expiring
    assert silenced not in expiring
    assert replaced not in expiring


def test_created_splits_issued_from_imported(session):
    from lemur.notifications.digest import get_created_certificates

    issued = CertificateFactory(authority=AuthorityFactory())
    issued.date_created = NOW.shift(hours=-2)
    imported = CertificateFactory()
    imported.date_created = NOW.shift(hours=-3)
    old = CertificateFactory(authority=AuthorityFactory())
    old.date_created = NOW.shift(days=-3)
    session.flush()

    created_issued, created_imported = get_created_certificates(NOW.shift(hours=-24))

    assert issued in created_issued and issued not in created_imported
    assert imported in created_imported and imported not in created_issued
    assert old not in created_issued


def test_revoked_comes_from_audit_log(session):
    from lemur.notifications.digest import get_revoked_certificates

    user = UserFactory()
    revoked = CertificateFactory()
    viewed = CertificateFactory()
    old_revoked = CertificateFactory()
    session.flush()
    session.add_all([
        Log(certificate_id=revoked.id, log_type="revoke_cert", user_id=user.id, logged_at=NOW.shift(hours=-1)),
        Log(certificate_id=viewed.id, log_type="key_view", user_id=user.id, logged_at=NOW.shift(hours=-1)),
        Log(certificate_id=old_revoked.id, log_type="revoke_cert", user_id=user.id, logged_at=NOW.shift(days=-2)),
    ])
    session.flush()

    revoked_certs = get_revoked_certificates(NOW.shift(hours=-24))

    assert revoked in revoked_certs
    assert viewed not in revoked_certs
    assert old_revoked not in revoked_certs


def test_failed_and_stuck_pending(session):
    from lemur.notifications.digest import (
        get_failed_pending_certificates,
        get_stuck_pending_certificates,
    )

    failed = PendingCertificateFactory()
    failed.resolved = True
    failed.resolved_cert_id = None
    issued = PendingCertificateFactory()
    issued_cert = CertificateFactory()
    session.flush()
    issued.resolved = True
    issued.resolved_cert_id = issued_cert.id
    stuck = PendingCertificateFactory()
    stuck.date_created = arrow.utcnow().shift(days=-2)
    fresh = PendingCertificateFactory()
    session.flush()

    since = arrow.utcnow().shift(hours=-24)
    failed_pending = get_failed_pending_certificates(since)
    stuck_pending = get_stuck_pending_certificates(since)

    assert failed in failed_pending and issued not in failed_pending
    assert stuck in stuck_pending and fresh not in stuck_pending


def empty_digest(**overrides):
    digest = {
        "now": NOW,
        "since": NOW.shift(hours=-24),
        "expiring": [],
        "issued": [],
        "imported": [],
        "revoked": [],
        "failed_pending": [],
        "stuck_pending": [],
        "reissue_overdue": [],
    }
    digest.update(overrides)
    return digest


def test_format_quiet_day(app):
    from lemur.notifications.digest import format_daily_digest

    payload = format_daily_digest(empty_digest())

    assert payload["blocks"][0] == {
        "type": "header",
        "text": {"type": "plain_text", "text": "Lemur daily digest"},
    }
    assert digest_text(payload).startswith("Nothing to report.")
    assert "0 issued, 0 revoked, 0 failures, 0 expiring within 14 days" in payload["text"]


def test_format_sections_and_cap(session, app):
    from lemur.notifications.digest import format_daily_digest

    deployed = expiring_cert(3)
    deployed.endpoints = [EndpointFactory(), EndpointFactory()]
    undeployed = [expiring_cert(10) for _ in range(12)]
    issued = CertificateFactory(replaces=[deployed])
    session.flush()

    payload = format_daily_digest(
        empty_digest(expiring=[deployed] + undeployed, issued=[issued], imported=[CertificateFactory()])
    )
    text = digest_text(payload)

    assert "*Deployed, expiring within 14 days* (1)" in text
    assert "2 endpoints" in text
    assert f"<https://lemur.example.com/#/certificates/{deployed.name}|" in text
    assert "*Not deployed, expiring within 14 days* (12)" in text
    assert "_...and 2 more_" in text
    assert "*Issued* (1)" in text
    assert f"replaces `{deployed.name}`" in text
    assert "1 imported or discovered by source sync" in payload["blocks"][-1]["elements"][0]["text"]
    assert all(len(b["text"]["text"]) <= 3000 for b in payload["blocks"] if "text" in b)


def test_send_skips_without_webhook(app):
    from lemur.notifications.digest import send_daily_digest

    with patch("lemur.notifications.digest.requests.post") as post:
        assert send_daily_digest(NOW) is False
    post.assert_not_called()


def test_send_posts_to_webhook(session, app):
    from lemur.notifications.digest import send_daily_digest

    webhook = "https://hooks.slack.com/services/T/B/X"
    with patch.dict(app.config, {"LEMUR_SLACK_DIGEST_WEBHOOK": webhook}), patch(
        "lemur.notifications.digest.requests.post",
        return_value=MagicMock(status_code=200),
    ) as post:
        assert send_daily_digest(NOW) is True

    assert post.call_args.args[0] == webhook
    assert post.call_args.kwargs["json"]["blocks"][0]["type"] == "header"


def test_send_raises_when_slack_rejects(session, app):
    from lemur.notifications.digest import send_daily_digest

    with patch.dict(app.config, {"LEMUR_SLACK_DIGEST_WEBHOOK": "https://hooks.slack.com/services/T/B/X"}), patch(
        "lemur.notifications.digest.requests.post",
        return_value=MagicMock(status_code=400, text="invalid_blocks"),
    ):
        with pytest.raises(Exception, match="invalid_blocks"):
            send_daily_digest(NOW)
