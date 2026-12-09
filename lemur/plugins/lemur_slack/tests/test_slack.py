from datetime import timedelta

import arrow

from lemur.tests.factories import NotificationFactory, CertificateFactory


def test_formatting(certificate):
    from lemur.plugins.lemur_slack.plugin import create_expiration_attachments
    from lemur.certificates.schemas import certificate_notification_output_schema

    data = [certificate_notification_output_schema.dump(certificate).data]

    attachment = {
        "title": certificate.name,
        "color": "danger",
        "fields": [
            {"short": True, "value": "joe@example.com", "title": "Owner"},
            {"short": True, "value": "Tuesday, December 31, 2047", "title": "Expires"},
            {"short": True, "value": 0, "title": "Endpoints Detected"},
        ],
        "title_link": "https://lemur.example.com/#/certificates/{name}".format(
            name=certificate.name
        ),
        "mrkdwn_in": ["text"],
        "text": "",
        "fallback": "",
    }

    assert attachment == create_expiration_attachments(data)[0]


def get_options():
    return [
        {"name": "interval", "value": 10},
        {"name": "unit", "value": "days"},
        {"name": "webhook", "value": "https://hooks.slack.com/services/api.test"},
    ]


def test_send_expiration_notification():
    from lemur.notifications.messaging import send_expiration_notifications

    prepare_test()

    assert send_expiration_notifications([], []) == (1, 0)  # Slack only


def test_send_expiration_notification_slack_disabled():
    from lemur.notifications.messaging import send_expiration_notifications

    prepare_test()

    assert send_expiration_notifications([], ["slack-notification"]) == (0, 0)


def prepare_test():
    notification = NotificationFactory(plugin_name="slack-notification")
    notification.options = get_options()

    now = arrow.utcnow()
    in_ten_days = now + timedelta(
        days=10, hours=1
    )  # a bit more than 10 days since we'll check in the future

    certificate = CertificateFactory()
    certificate.not_after = in_ten_days
    certificate.notifications.append(notification)
