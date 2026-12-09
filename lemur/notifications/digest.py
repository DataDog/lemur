"""
.. module: lemur.notifications.digest
    :platform: Unix

Builds and posts the daily Slack digest, the single place Lemur reports on
certificate lifecycle events. Everything is read back from the database when
the digest runs, so nothing has to be recorded at the time an event happens.
"""

from datetime import timedelta

import arrow
import requests
from flask import current_app
from sqlalchemy import and_, not_
from sqlalchemy.sql.expression import false, true

from lemur import database
from lemur.certificates.models import Certificate
from lemur.certificates.service import get_all_pending_reissue
from lemur.common.utils import windowed_query
from lemur.logs.models import Log
from lemur.pending_certificates.models import PendingCertificate

DEFAULT_EXPIRING_DAYS = 14
DEFAULT_MAX_ITEMS = 10
DEFAULT_TITLE = "Lemur daily digest"
# Slack rejects section text over 3000 characters.
MAX_SECTION_CHARS = 2900
MAX_NAME_CHARS = 90
SLACK_TIMEOUT_SECONDS = 10


def _excluded(query, model, exclude):
    if not exclude:
        return query
    return query.filter(and_(*[~model.name.ilike(f"%{e}%") for e in exclude]))


def get_expiring_certificates(now, exclude=None):
    """Live certificates expiring soon that nothing has replaced yet."""
    days = current_app.config.get("LEMUR_DIGEST_EXPIRING_DAYS", DEFAULT_EXPIRING_DAYS)
    q = (
        database.db.session.query(Certificate)
        .filter(Certificate.not_after <= now + timedelta(days=days))
        .filter(Certificate.notify == true())
        .filter(Certificate.expired == false())
        .filter(Certificate.revoked == false())
        .filter(Certificate.deleted.isnot(True))
        .filter(not_(Certificate.replaced.any()))
    )
    q = _excluded(q, Certificate, exclude)
    certs = list(windowed_query(q, Certificate.id, 10000))
    return sorted(certs, key=lambda c: c.not_after)


def get_created_certificates(since, exclude=None):
    """Certificates created since the cutoff, split into issued and imported."""
    q = database.db.session.query(Certificate).filter(
        Certificate.date_created >= since
    )
    q = _excluded(q, Certificate, exclude)
    issued, imported = [], []
    for cert in q.order_by(Certificate.date_created):
        (issued if cert.authority_id is not None else imported).append(cert)
    return issued, imported


def get_revoked_certificates(since):
    """Certificates revoked through Lemur since the cutoff, from the audit log."""
    return (
        database.db.session.query(Certificate)
        .join(Log, Log.certificate_id == Certificate.id)
        .filter(Log.log_type == "revoke_cert")
        .filter(Log.logged_at >= since)
        .order_by(Log.logged_at)
        .distinct()
        .all()
    )


def get_failed_pending_certificates(since):
    """Pending certificates that were given up on since the cutoff without issuing."""
    return (
        database.db.session.query(PendingCertificate)
        .filter(PendingCertificate.resolved == true())
        .filter(PendingCertificate.resolved_cert_id.is_(None))
        .filter(PendingCertificate.last_updated >= since)
        .order_by(PendingCertificate.last_updated)
        .all()
    )


def get_stuck_pending_certificates(since):
    """Pending certificates still unresolved after a full digest window."""
    return (
        database.db.session.query(PendingCertificate)
        .filter(PendingCertificate.resolved == false())
        .filter(PendingCertificate.date_created < since)
        .order_by(PendingCertificate.date_created)
        .all()
    )


def build_daily_digest(now=None):
    """Collect everything the digest reports on for the 24 hours ending at ``now``."""
    now = now or arrow.utcnow()
    since = now.shift(hours=-24)
    exclude = current_app.config.get("EXCLUDE_CN_FROM_NOTIFICATION", [])
    issued, imported = get_created_certificates(since, exclude)
    return {
        "now": now,
        "since": since,
        "expiring": get_expiring_certificates(now, exclude),
        "issued": issued,
        "imported": imported,
        "revoked": get_revoked_certificates(since),
        "failed_pending": get_failed_pending_certificates(since),
        "stuck_pending": get_stuck_pending_certificates(since),
        # The digest runs after the daily reissue job, so anything still due has failed to reissue.
        "reissue_overdue": sorted(get_all_pending_reissue(), key=lambda c: c.not_after),
    }


def _certificate_link(name):
    hostname = current_app.config.get("LEMUR_HOSTNAME")
    label = name if len(name) <= MAX_NAME_CHARS else name[: MAX_NAME_CHARS - 3] + "..."
    if not hostname:
        return f"`{label}`"
    return f"<https://{hostname}/#/certificates/{name}|{label}>"


def _expiry(cert, now):
    days = (cert.not_after - now).days
    return f"expires {cert.not_after.format('MMM D')} ({days}d)"


def _section(title, items, render):
    """One Block Kit section: a bold title with a count, then one line per item."""
    max_items = current_app.config.get("LEMUR_DIGEST_MAX_ITEMS", DEFAULT_MAX_ITEMS)
    text = f"*{title}* ({len(items)})"
    shown = 0
    for item in items[:max_items]:
        line = "\n• " + render(item)
        if len(text) + len(line) > MAX_SECTION_CHARS:
            break
        text += line
        shown += 1
    if shown < len(items):
        text += f"\n_...and {len(items) - shown} more_"
    return {"type": "section", "text": {"type": "mrkdwn", "text": text}}


def format_daily_digest(digest):
    """Render the digest as a Slack Block Kit payload."""
    now = digest["now"]
    title = current_app.config.get("LEMUR_DIGEST_TITLE", DEFAULT_TITLE)
    expiring_days = current_app.config.get(
        "LEMUR_DIGEST_EXPIRING_DAYS", DEFAULT_EXPIRING_DAYS
    )

    def expiring_line(cert):
        endpoints = len(cert.endpoints)
        where = f"{endpoints} endpoint{'s' if endpoints != 1 else ''}" if endpoints else "not deployed"
        return f"{_certificate_link(cert.name)} · {_expiry(cert, now)} · {where} · {cert.owner}"

    def issued_line(cert):
        replaces = ", ".join(c.name for c in cert.replaces)
        suffix = f" · replaces `{replaces[:MAX_NAME_CHARS]}`" if replaces else ""
        return f"{_certificate_link(cert.name)} · {cert.owner}{suffix}"

    def revoked_line(cert):
        return f"{_certificate_link(cert.name)} · {cert.owner}"

    def pending_line(pending):
        attempts = pending.number_attempts or 0
        return f"`{pending.name}` · {attempts} attempt{'s' if attempts != 1 else ''} · {pending.owner}"

    def overdue_line(cert):
        return f"{_certificate_link(cert.name)} · {_expiry(cert, now)} · {cert.owner}"

    deployed = [c for c in digest["expiring"] if c.endpoints]
    undeployed = [c for c in digest["expiring"] if not c.endpoints]
    failures = digest["failed_pending"] + digest["stuck_pending"]

    sections = []
    if digest["reissue_overdue"]:
        sections.append(_section("Due for reissue but not replaced", digest["reissue_overdue"], overdue_line))
    if digest["failed_pending"]:
        sections.append(_section("Issuance failed", digest["failed_pending"], pending_line))
    if digest["stuck_pending"]:
        sections.append(_section("Still pending after 24h", digest["stuck_pending"], pending_line))
    if deployed:
        sections.append(_section(f"Deployed, expiring within {expiring_days} days", deployed, expiring_line))
    if undeployed:
        sections.append(_section(f"Not deployed, expiring within {expiring_days} days", undeployed, expiring_line))
    if digest["issued"]:
        sections.append(_section("Issued", digest["issued"], issued_line))
    if digest["revoked"]:
        sections.append(_section("Revoked", digest["revoked"], revoked_line))

    summary = (
        f"{len(digest['issued'])} issued, {len(digest['revoked'])} revoked, "
        f"{len(failures) + len(digest['reissue_overdue'])} failures, "
        f"{len(digest['expiring'])} expiring within {expiring_days} days"
    )
    context = f"Last 24h, since {digest['since'].format('YYYY-MM-DD HH:mm')} UTC"
    if digest["imported"]:
        context += f" · {len(digest['imported'])} imported or discovered by source sync"

    blocks = [
        {"type": "header", "text": {"type": "plain_text", "text": title}},
        {"type": "section", "text": {"type": "mrkdwn", "text": summary if sections else "Nothing to report. " + summary}},
    ]
    for section in sections:
        blocks += [{"type": "divider"}, section]
    blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": context}]})

    return {"text": f"{title}: {summary}", "blocks": blocks}


def send_daily_digest(now=None):
    """
    Build the digest and post it to the configured Slack webhook.

    Returns False when no webhook is configured. Raises when Slack rejects the message,
    so the scheduled task reports the failure.
    """
    webhook = current_app.config.get("LEMUR_SLACK_DIGEST_WEBHOOK")
    if not webhook:
        current_app.logger.warning(
            "LEMUR_SLACK_DIGEST_WEBHOOK is not set; skipping the daily Slack digest."
        )
        return False

    payload = format_daily_digest(build_daily_digest(now))
    response = requests.post(webhook, json=payload, timeout=SLACK_TIMEOUT_SECONDS)
    if response.status_code != 200:
        raise Exception(
            f"Slack rejected the daily digest: {response.status_code} {response.text}"
        )
    return True
