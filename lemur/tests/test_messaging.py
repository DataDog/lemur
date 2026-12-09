from datetime import timedelta

import arrow
import pytest
from freezegun import freeze_time

from lemur.tests.factories import CertificateFactory, EndpointFactory


def test_needs_notification(app, certificate, notification):
    from lemur.notifications.messaging import needs_notification

    assert not needs_notification(certificate)

    with pytest.raises(Exception):
        notification.options = [
            {"name": "interval", "value": 10},
            {"name": "unit", "value": "min"},
        ]
        certificate.notifications.append(notification)
        needs_notification(certificate)

    certificate.notifications[0].options = [
        {"name": "interval", "value": 10},
        {"name": "unit", "value": "days"},
    ]
    assert not needs_notification(certificate)

    delta = certificate.not_after - timedelta(days=10)
    with freeze_time(delta.datetime):
        assert needs_notification(certificate)


def test_get_certificates(app, certificate, notification):
    from lemur.notifications.messaging import get_certificates

    certificate.not_after = arrow.utcnow() + timedelta(days=30)
    delta = certificate.not_after - timedelta(days=2)

    notification.options = [
        {"name": "interval", "value": 2},
        {"name": "unit", "value": "days"},
    ]

    with freeze_time(delta.datetime):
        # no notification
        certs = len(get_certificates())

        # with notification
        certificate.notifications.append(notification)
        assert len(get_certificates()) > certs

        certificate.notify = False
        assert len(get_certificates()) == certs

    # expired
    delta = certificate.not_after + timedelta(days=2)
    with freeze_time(delta.datetime):
        certificate.notifications.append(notification)
        assert len(get_certificates()) == 0


def test_get_eligible_certificates(app, certificate, notification):
    from lemur.notifications.messaging import get_eligible_certificates

    certificate.notifications.append(notification)
    certificate.notifications[0].options = [
        {"name": "interval", "value": 10},
        {"name": "unit", "value": "days"},
    ]

    delta = certificate.not_after - timedelta(days=10)
    with freeze_time(delta.datetime):
        assert get_eligible_certificates() == {
            certificate.owner: {notification.label: [(notification, certificate)]}
        }


def test_get_eligible_certificates_multiple(app, notification):
    from lemur.notifications.messaging import get_eligible_certificates

    options = [
        {"name": "interval", "value": 10},
        {"name": "unit", "value": "days"},
    ]
    cert_1 = create_cert_that_expires_in_days(10)
    cert_1.notifications.append(notification)
    cert_1.notifications[0].options = options
    cert_2 = create_cert_that_expires_in_days(10)
    # cert 2 has a different owner
    cert_2.notifications.append(notification)
    cert_2.notifications[0].options = options
    cert_3 = create_cert_that_expires_in_days(10)
    cert_3.owner = cert_1.owner
    cert_3.notifications.append(notification)
    cert_3.notifications[0].options = options

    delta = cert_1.not_after - timedelta(days=10)
    with freeze_time(delta.datetime):
        assert get_eligible_certificates() == {
            cert_1.owner: {
                notification.label: [(notification, cert_1), (notification, cert_3)]
            },
            cert_2.owner: {notification.label: [(notification, cert_2)]},
        }


def test_send_expiration_notification(certificate, notification, notification_plugin):
    from lemur.notifications.messaging import send_expiration_notifications

    certificate.notifications.append(notification)
    certificate.notifications[0].options = [
        {"name": "interval", "value": 10},
        {"name": "unit", "value": "days"},
    ]

    delta = certificate.not_after - timedelta(days=10)
    with freeze_time(delta.datetime):
        # one plugin notification, no extra email to the owner or security team
        assert send_expiration_notifications([], []) == (1, 0)


def test_send_expiration_notification_plugin_disabled(
    certificate, notification, notification_plugin
):
    from lemur.notifications.messaging import send_expiration_notifications

    certificate.notifications.append(notification)
    certificate.notifications[0].options = [
        {"name": "interval", "value": 10},
        {"name": "unit", "value": "days"},
    ]

    delta = certificate.not_after - timedelta(days=10)
    with freeze_time(delta.datetime):
        # no notifications sent since the "test-notification" plugin is disabled
        assert send_expiration_notifications([], ["test-notification"]) == (0, 0)


def test_send_expiration_notification_with_no_notifications(
    certificate, notification, notification_plugin
):
    from lemur.notifications.messaging import send_expiration_notifications

    delta = certificate.not_after - timedelta(days=10)
    with freeze_time(delta.datetime):
        assert send_expiration_notifications([], []) == (0, 0)


def create_cert_that_expires_in_days(days, serial=None, domains=None, owner=None):
    import random
    from random import randrange
    from string import ascii_lowercase

    now = arrow.utcnow()
    not_after = now + timedelta(
        days=days, hours=1
    )  # a bit more than specified since we'll check in the future

    certificate = CertificateFactory()
    certificate.not_after = not_after
    certificate.notify = True
    certificate.owner = (
        "".join(random.choice(ascii_lowercase) for _ in range(10)) + "@example.com"
    )
    endpoints = []
    for i in range(0, randrange(0, 5)):
        endpoints.append(EndpointFactory())
    certificate.endpoints = endpoints
    if serial:
        certificate.serial = serial
    if owner:
        certificate.owner = owner
    if domains:
        certificate.domains = domains
    return certificate
