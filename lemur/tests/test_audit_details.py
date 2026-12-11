import json
from types import SimpleNamespace
from unittest.mock import patch

from flask import Flask, g

from lemur.logs import service as log_service


def certificate(**overrides):
    fields = dict(
        id=7,
        name="example-cert",
        owner="team@example.com",
        description="first",
        notify=True,
        rotation=False,
        rotation_policy=SimpleNamespace(name="default"),
        destinations=[SimpleNamespace(label="aws-a")],
        notifications=[SimpleNamespace(label="email-team")],
        roles=[SimpleNamespace(name="team@example.com")],
    )
    fields.update(overrides)
    return SimpleNamespace(**fields)


def test_diff_reports_changed_scalars_and_list_membership():
    before = {"owner": "a", "rotation": False, "destinations": ["x", "y"], "notify": True}
    after = {"owner": "b", "rotation": False, "destinations": ["y", "z"], "notify": True}

    assert log_service.diff(before, after) == {
        "destinations": {"added": ["z"], "removed": ["x"]},
        "owner": {"from": "a", "to": "b"},
    }


def test_diff_falls_back_to_from_to_for_lists_of_dicts():
    before = {"options.paths": [{"path": "a"}]}
    after = {"options.paths": [{"path": "b"}]}

    assert log_service.diff(before, after) == {
        "options.paths": {"from": [{"path": "a"}], "to": [{"path": "b"}]}
    }


def test_certificate_snapshot_diff():
    before = log_service.certificate_snapshot(certificate())
    after = log_service.certificate_snapshot(
        certificate(rotation=True, destinations=[SimpleNamespace(label="aws-b")])
    )

    assert log_service.diff(before, after) == {
        "destinations": {"added": ["aws-b"], "removed": ["aws-a"]},
        "rotation": {"from": False, "to": True},
    }


def test_plugin_object_snapshot_leaves_out_sensitive_options():
    destination = SimpleNamespace(
        label="sftp",
        plugin_name="test-plugin",
        description="d",
        options=[
            {"name": "host", "value": "example.com"},
            {"name": "password", "value": "secret-sentinel"},
        ],
    )
    definitions = SimpleNamespace(options=[{"name": "host"}, {"name": "password", "sensitive": True}])

    with patch("lemur.plugins.utils.plugins.get", return_value=definitions):
        snapshot = log_service.plugin_object_snapshot(destination)

    assert snapshot == {
        "label": "sftp",
        "plugin": "test-plugin",
        "description": "d",
        "options.host": "example.com",
    }


def test_notification_diff_never_contains_the_slack_webhook():
    from lemur.plugins.lemur_slack.plugin import SlackNotificationPlugin

    def notification(webhook):
        return SimpleNamespace(
            label="slack-team",
            plugin_name="slack-notification",
            description="d",
            options=[
                {"name": "webhook", "value": webhook},
                {"name": "username", "value": "lemur"},
                {"name": "recipients", "value": "#certs"},
            ],
        )

    with patch("lemur.plugins.utils.plugins.get", return_value=SlackNotificationPlugin()):
        before = log_service.plugin_object_snapshot(
            notification("https://hooks.slack.com/services/OLD-SECRET-SENTINEL")
        )
        after = log_service.plugin_object_snapshot(
            notification("https://hooks.slack.com/services/NEW-SECRET-SENTINEL")
        )
    changes = log_service.diff(before, after)

    assert "SECRET-SENTINEL" not in json.dumps([before, after, changes])
    assert "options.webhook" not in before
    assert changes == {}


def test_plugin_options_snapshot_hides_values_for_unknown_plugins():
    options = [{"name": "token", "value": "secret-sentinel"}]

    with patch("lemur.plugins.utils.plugins.get", side_effect=KeyError("unknown")):
        snapshot = log_service.plugin_options_snapshot("unknown-plugin", options)

    assert snapshot == {"token": "<not shown>"}


def test_create_logs_actor_request_target_and_changes():
    app = Flask(__name__)
    user = SimpleNamespace(id=1, email="maxime@example.com")
    cert = certificate()
    headers = {"X-Forwarded-For": "203.0.113.9, 10.0.0.1", "User-Agent": "curl/8"}

    with app.test_request_context("/api/1/certificates/7", method="PUT", headers=headers):
        g.caller_api_key = "maxime-sandbox"
        with patch.object(app.logger, "info") as info, patch.object(log_service, "database"):
            log_service.create(
                user, "update_cert", certificate=cert, changes={"owner": {"from": "a", "to": "b"}}
            )

    logged = info.call_args.args[0]
    assert logged["function"] == "lemur-audit"
    assert logged["user"] == "maxime@example.com"
    assert logged["certificate"] == "example-cert"
    assert logged["actor"] == {"email": "maxime@example.com", "api_key": "maxime-sandbox"}
    assert logged["target"] == {"type": "certificate", "id": 7, "name": "example-cert"}
    assert logged["request"] == {
        "method": "PUT",
        "path": "/api/1/certificates/7",
        "forwarded_for": "203.0.113.9, 10.0.0.1",
        "remote_addr": None,
        "user_agent": "curl/8",
    }
    assert logged["changes"] == {"owner": {"from": "a", "to": "b"}}
    assert logged["outcome"] == "success"


def test_audit_log_outside_a_request_has_no_request_details():
    app = Flask(__name__)

    with app.app_context():
        with patch.object(app.logger, "info") as info:
            log_service.audit_log("update_source", "aws", "Updating source", changes={"x": 1})

    logged = info.call_args.args[0]
    assert logged["user"] == "LEMUR"
    assert logged["actor"] == {"email": "LEMUR"}
    assert logged["request"] == {}
    assert logged["changes"] == {"x": 1}


def test_write_access_required_logs_denied_writes():
    from lemur.auth.service import write_access_required

    app = Flask(__name__)

    @write_access_required
    def view():
        return "ok"

    with app.test_request_context("/api/1/destinations/3", method="DELETE"):
        g.current_user = SimpleNamespace(email="reader@example.com")
        with patch("lemur.auth.service.write_permission") as permission, patch.object(
            log_service, "audit_log"
        ) as audit_log:
            permission.can.return_value = False
            result = view()

    assert result[1] == 403
    audit_log.assert_called_once_with(
        "denied_write",
        "/api/1/destinations/3",
        "Write denied: operator role required",
        outcome="denied",
    )
