"""Destination delivery during issuance, import and renewal (CLOUDR-2755)."""
from copy import deepcopy
from unittest import mock

import pytest
from cryptography import x509

from lemur.tests.vectors import CSR_STR, SAN_CERT_KEY


@pytest.fixture(autouse=True)
def remove_test_destinations(session):
    """Delete destinations these tests commit.

    Other tests in this package list destinations or expect low IDs to be free,
    and several destinations here use plugin names only known while patched.
    """
    from sqlalchemy import func

    from lemur.destinations.models import Destination

    before = session.query(func.max(Destination.id)).scalar() or 0
    yield
    session.rollback()
    # Association rows go with them through ON DELETE CASCADE.
    Destination.query.filter(Destination.id > before).delete(synchronize_session=False)
    session.commit()


@pytest.mark.parametrize("entry_point", ["create", "upload", "acme"])
@pytest.mark.parametrize("failure", ["later_destination", "commit_after_upload"])
@pytest.mark.parametrize("include_acm", [True, False], ids=["acm", "non_acm"])
def test_renewal_continues_past_destination_failure(
    app, session, authority, renewal_certificates, entry_point, failure, include_acm
):
    from lemur import database
    from lemur.certificates import service
    from lemur.certificates.models import Certificate
    from lemur.pending_certificates import service as pending_service
    from lemur.plugins.base import plugins
    from lemur.plugins.lemur_aws import acm
    from lemur.plugins.lemur_aws.plugin import ACMDestinationPlugin
    from lemur.tests.factories import (
        CertificateFactory,
        DestinationFactory,
        RoleFactory,
        UserFactory,
    )

    old_body, new_body = (
        renewal_certificates(30).strip(),
        renewal_certificates(90).strip(),
    )
    user = UserFactory()
    RoleFactory(name=user.email)
    old = CertificateFactory(body=old_body, chain=None, authority=authority, user=user)
    options = deepcopy(ACMDestinationPlugin.options)
    first_destination = DestinationFactory(
        plugin_name="aws-acm-destination" if include_acm else "first-destination",
        options=options if include_acm else [],
    )
    other_destination = DestinationFactory(options=[])
    later_destination = DestinationFactory(
        plugin_name="later-destination", options=[]
    )
    session.commit()
    old_id, authority_id = old.id, authority.id
    destinations = [first_destination, other_destination, later_destination]
    destination_ids = [destination.id for destination in destinations]
    inventory = [{"arn": "arn:stable", "body": old_body}]
    client = mock.Mock()
    first_plugin = mock.Mock(requires_key=True)
    other_plugin = mock.Mock(requires_key=True)
    # A healthy plugin after the failing one: proves delivery continues
    # past a failure instead of aborting the rest.
    later_plugin = mock.Mock(requires_key=True)
    pending = None
    real_commit = database.commit
    first_uploaded = False
    commit_failure_injected = False

    def assert_certificate_saved():
        # Use a separate connection to prove persistence, not just an ORM flush.
        from sqlalchemy import select

        with database.db.engine.connect() as connection:
            saved = connection.execute(
                select([Certificate.id]).where(Certificate.body == new_body)
            ).scalar()
        assert saved is not None

    def accept_import(**kwargs):
        nonlocal first_uploaded
        assert_certificate_saved()
        inventory[0]["body"] = kwargs["Certificate"].decode()
        first_uploaded = True
        return {"CertificateArn": "arn:stable"}

    def fail_commit_after_upload():
        nonlocal commit_failure_injected
        if failure == "commit_after_upload" and first_uploaded and not commit_failure_injected:
            # Fail only this delivery's commit, not every later ACME bookkeeping commit.
            commit_failure_injected = True
            raise RuntimeError("simulated database failure")
        real_commit()

    def accept_first_upload(*args, **kwargs):
        nonlocal first_uploaded
        assert_certificate_saved()
        first_uploaded = True

    first_plugin.upload.side_effect = accept_first_upload
    client.import_certificate.side_effect = accept_import
    if failure == "later_destination":
        other_plugin.upload.side_effect = RuntimeError("simulated destination failure")
    uploader = acm.upload_cert.__wrapped__

    def upload_to_fake_acm(*args, **kwargs):
        return uploader(*args, **kwargs, client=client)

    data = dict(
        body=new_body,
        private_key=SAN_CERT_KEY,
        chain=None,
        owner=user.email,
        creator=user,
        authority=authority,
        replaces=[old],
        destinations=destinations,
        common_name="example.com",
        key_type="RSA2048",
        rotation=True,
        extensions={
            "sub_alt_names": {
                "names": [x509.DNSName("example.com"), x509.DNSName("www.example.com")]
            }
        },
    )
    with (
        mock.patch.object(service, "create_certificate_roles", return_value=[]),
        mock.patch.object(
            plugins,
            "get",
            side_effect=lambda name: (
                ACMDestinationPlugin()
                if name == "aws-acm-destination"
                else first_plugin
                if name == "first-destination"
                else later_plugin
                if name == "later-destination"
                else other_plugin
            ),
        ),
        mock.patch.object(acm, "_get_imported_certificates", return_value=inventory),
        mock.patch.object(acm, "upload_cert", side_effect=upload_to_fake_acm),
    ):
        if entry_point == "acme":
            with (
                mock.patch.dict(app.config, ACME_DISABLE_AUTORESOLVE=True),
                mock.patch.object(
                    service,
                    "mint",
                    return_value=(None, SAN_CERT_KEY, None, "pending-order", CSR_STR),
                ),
            ):
                pending = service.create(**data)
                session.refresh(pending)

        with (
            mock.patch.object(database, "commit", side_effect=fail_commit_after_upload),
            mock.patch.object(
                service,
                "mint",
                return_value=(new_body, SAN_CERT_KEY, None, "issued-order", None),
            ) as mint,
        ):
            if entry_point == "acme":
                pending_service.create_certificate(
                    pending,
                    dict(body=new_body, chain=None, external_id="issued-order"),
                    user,
                )
            else:
                getattr(service, entry_point)(**data)

        assert client.import_certificate.call_count == int(include_acm)
        assert first_plugin.upload.call_count == int(not include_acm)
        assert first_uploaded
        assert commit_failure_injected == (failure == "commit_after_upload")
        other_plugin.upload.assert_called_once()
        later_plugin.upload.assert_called_once()
        session.expire_all()
        saved = Certificate.query.filter_by(body=new_body).one()
        assert saved.private_key == SAN_CERT_KEY.strip()
        assert saved.authority_id == authority_id
        assert [certificate.id for certificate in saved.replaces] == [old_id]
        # A failed delivery no longer aborts the ones after it. The failing
        # destination stays unattached and can be retried by manually
        # reattaching this saved certificate.
        if failure == "later_destination":
            assert [destination.id for destination in saved.destinations] == [
                destination_ids[0],
                destination_ids[2],
            ]
            expected_ids = [destination_ids[1]]
        else:
            assert {destination.id for destination in saved.destinations} == {
                destination_ids[1], destination_ids[2],
            }
            expected_ids = [destination_ids[0]]
        if pending is not None:
            assert pending.resolved
            assert pending.resolved_cert_id == saved.id

        # Retry delivery using the saved material, without calling the issuer again.
        other_plugin.upload.side_effect = None
        missing = [
            destination
            for destination in destinations
            if destination.id in expected_ids
        ]
        assert service.upload_saved_renewal(saved, missing) == []
        assert {destination.id for destination in saved.destinations} == set(
            destination_ids
        )
        assert Certificate.query.filter_by(body=new_body).count() == 1
        assert inventory[0]["body"] == (new_body if include_acm else old_body)
        assert client.import_certificate.call_count == int(include_acm)
        later_plugin.upload.assert_called_once()
        assert mint.call_count == int(entry_point == "create")


def test_upload_saved_renewal_reports_failed_destinations(session):
    """Failures are returned and counted once per certificate, successes are not."""
    from lemur.certificates import service
    from lemur.plugins.base import plugins
    from lemur.tests.factories import CertificateFactory, DestinationFactory

    cert = CertificateFactory()
    failing = DestinationFactory(plugin_name="failing-destination", options=[])
    healthy = DestinationFactory(plugin_name="healthy-destination", options=[])
    session.commit()
    failing_plugin = mock.Mock(requires_key=False)
    failing_plugin.upload.side_effect = RuntimeError("simulated destination failure")
    healthy_plugin = mock.Mock(requires_key=False)

    def attach_failed_calls(send):
        return [c for c in send.call_args_list if c.args[0] == "certificate_destination_attach_failed"]

    with (
        mock.patch.object(
            plugins,
            "get",
            side_effect=lambda name: (
                failing_plugin if name == "failing-destination" else healthy_plugin
            ),
        ),
        mock.patch.object(service.metrics, "send") as send,
    ):
        failed = service.upload_saved_renewal(cert, [failing, healthy])
        assert failed == [(failing.id, failing.label)]
        assert [d.id for d in cert.destinations] == [healthy.id]
        assert attach_failed_calls(send) == [
            mock.call(
                "certificate_destination_attach_failed",
                "counter",
                1,
                metric_tags={"certificate": cert.name},
            )
        ]

        send.reset_mock()
        failing_plugin.upload.side_effect = None
        assert service.upload_saved_renewal(cert, [failing]) == []
        assert {d.id for d in cert.destinations} == {healthy.id, failing.id}
        assert attach_failed_calls(send) == []


def test_new_certificate_upload_failure_fails_and_saves_nothing(session, logged_in_user):
    """Only renewals defer delivery. A new certificate still fails on upload."""
    from lemur.certificates import service
    from lemur.certificates.models import Certificate
    from lemur.plugins.base import plugins
    from lemur.tests.factories import DestinationFactory, UserFactory
    from lemur.tests.vectors import INTERMEDIATE_CERT_STR, SAN_CERT_KEY, SAN_CERT_STR

    user = UserFactory()
    failing = DestinationFactory(plugin_name="failing-destination", options=[])
    healthy = DestinationFactory(plugin_name="healthy-destination", options=[])
    session.commit()
    failing_plugin = mock.Mock(requires_key=True)
    failing_plugin.upload.side_effect = RuntimeError("simulated destination failure")
    healthy_plugin = mock.Mock(requires_key=True)

    with (
        mock.patch.object(service, "create_certificate_roles", return_value=[]),
        mock.patch.object(
            plugins,
            "get",
            side_effect=lambda name: (
                failing_plugin if name == "failing-destination" else healthy_plugin
            ),
        ),
        pytest.raises(RuntimeError, match="simulated destination failure"),
    ):
        service.upload(
            body=SAN_CERT_STR,
            private_key=SAN_CERT_KEY,
            chain=INTERMEDIATE_CERT_STR,
            owner=user.email,
            creator=user,
            destinations=[failing, healthy],
            name="new-certificate-delivery",
        )

    session.rollback()
    assert not Certificate.query.filter(
        Certificate.name.like("new-certificate-delivery%")
    ).count()
    healthy_plugin.upload.assert_not_called()


def test_scheduled_reissue_delivers_past_failed_destination(
    app, session, issuer_plugin, crypto_authority, certificate, logged_in_user
):
    """Through the reissue job with a real issuer: one failed upload does not stop the rest."""
    from sqlalchemy import select

    from lemur import database
    from lemur.certificates import cli
    from lemur.certificates.models import (
        Certificate,
        certificate_destination_associations as links,
    )
    from lemur.plugins.base import plugins
    from lemur.tests.factories import DestinationFactory

    names = ["first-destination", "failing-destination", "last-destination"]
    destinations = [DestinationFactory(plugin_name=name, options=[]) for name in names]
    certificate.authority = crypto_authority
    with mock.patch.dict(app.config, LEMUR_DISABLE_DESTINATION_UPLOADS=True):
        certificate.destinations = destinations
        session.commit()
    old_id = certificate.id
    first_id, failed_id, last_id = (destination.id for destination in destinations)
    uploads = {name: mock.Mock(requires_key=True) for name in names}
    uploads["failing-destination"].upload.side_effect = RuntimeError(
        "simulated destination failure"
    )
    real_get = plugins.get

    with (
        mock.patch.object(
            plugins, "get", side_effect=lambda name: uploads.get(name) or real_get(name)
        ),
        mock.patch.object(cli, "print_certificate_details"),
        mock.patch.object(cli, "validate_certificate", return_value=None),
        mock.patch.object(cli, "get_all_pending_reissue", return_value=[certificate]),
    ):
        cli.reissue(None, False, True)

    for plugin in uploads.values():
        plugin.upload.assert_called_once()
    session.expire_all()
    replacement = Certificate.query.filter(Certificate.replaces.any(id=old_id)).one()
    # A separate connection proves the rows were committed, not just flushed.
    with database.db.engine.connect() as connection:
        committed = {
            row[0]
            for row in connection.execute(
                select([links.c.destination_id]).where(
                    links.c.certificate_id == replacement.id
                )
            )
        }
    assert committed == {first_id, last_id}
    assert failed_id not in committed


def test_reissue_batch_rolls_back_only_the_failed_certificate(
    session, issuer_plugin, crypto_authority, logged_in_user
):
    """A replacement that fails while being built is not saved by the next commit."""
    from sqlalchemy import select

    from lemur import database
    from lemur.certificates import cli
    from lemur.certificates.models import (
        Certificate,
        certificate_replacement_associations as links,
    )
    from lemur.tests.factories import CertificateFactory, UserFactory

    user = UserFactory()
    first, failed, last = (CertificateFactory(user=user) for _ in range(3))
    session.commit()
    for certificate in (first, failed, last):
        certificate.authority = crypto_authority
    session.commit()
    first_id, failed_id, last_id = first.id, failed.id, last.id
    check = Certificate.check_integrity

    def fail_for_failed(self):
        # Fails while building the replacement, after replaces is already set.
        if self.description.startswith(f"Reissued by Lemur for cert ID {failed_id}"):
            raise AssertionError("simulated chain verification failure")
        return check(self)

    with (
        mock.patch.object(Certificate, "check_integrity", fail_for_failed),
        mock.patch.object(cli, "print_certificate_details"),
        mock.patch.object(cli, "validate_certificate", return_value=None),
        mock.patch.object(
            cli, "get_all_pending_reissue", return_value=[first, failed, last]
        ),
    ):
        with pytest.raises(RuntimeError, match="Certificate reissuance failed"):
            cli.reissue(None, False, True)

    # A separate connection shows what was committed, not what the session holds.
    with database.db.engine.connect() as connection:
        replaced = [
            row[0]
            for row in connection.execute(select([links.c.replaced_certificate_id]))
        ]
        notify = dict(
            connection.execute(
                select([Certificate.id, Certificate.notify]).where(
                    Certificate.id.in_([first_id, failed_id, last_id])
                )
            ).fetchall()
        )
    # Committed before the failure, so the rollback must not undo it.
    assert replaced.count(first_id) == 1
    # The failed attempt left nothing behind.
    assert failed_id not in replaced
    assert notify[failed_id] is True
    # The batch continued, and its commit did not carry the failed attempt.
    assert replaced.count(last_id) == 1
