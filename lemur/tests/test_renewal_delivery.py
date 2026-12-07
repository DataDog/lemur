from datetime import datetime, timedelta
import importlib.util
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from sqlalchemy import select
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations

from lemur import database
from lemur.certificates import cli, service
from lemur.certificates.models import Certificate
from lemur.models import certificate_pending_destination_associations
from lemur.pending_certificates import service as pending_service
from lemur.plugins.base import plugins
from lemur.tests.factories import (
    CertificateFactory,
    DestinationFactory,
    RoleFactory,
    RotationPolicyFactory,
    UserFactory,
)
from lemur.tests.vectors import CSR_STR, SAN_CERT_KEY


@pytest.fixture
def renewal_material(private_key):
    def make(days):
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "example.com")])
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.utcnow() - timedelta(days=1))
            .not_valid_after(datetime.utcnow() + timedelta(days=days))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("example.com")]), False
            )
            .sign(private_key, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM)
            .decode()
            .strip()
        )

    return make(20), make(90)


@pytest.mark.parametrize("entry_point", ["create", "upload", "acme"])
@pytest.mark.parametrize("failed_index", [0, 1, 2])
@pytest.mark.parametrize("failure_mode", ["upload", "commit"])
def test_failed_renewal_keeps_every_target_and_retries_same_certificate(
    app,
    session,
    authority,
    renewal_material,
    entry_point,
    failed_index,
    failure_mode,
):
    old_body, new_body = renewal_material
    user = UserFactory()
    RoleFactory(name=user.email)
    old = CertificateFactory(
        body=old_body,
        chain=None,
        authority=authority,
        user=user,
        notify=True,
        rotation=True,
    )
    destinations = [
        DestinationFactory(plugin_name="cert-orchestration-adapter-dest", options=[])
        for _ in range(3)
    ]
    plugin = Mock(requires_key=True)
    with patch.object(plugins, "get", return_value=plugin):
        old.destinations = destinations
        session.commit()
    destination_ids = {d.id for d in destinations}
    failing_label = destinations[failed_index].label
    calls = []
    failing = True
    pending = None
    uploaded_label = None
    real_commit = database.commit

    def commit():
        if failing and failure_mode == "commit" and uploaded_label == failing_label:
            raise RuntimeError("simulated database commit failure after upload")
        real_commit()

    # Give each mock destination a stable, distinguishable upload argument.
    for d in destinations:
        d.options = [{"name": "test-label", "value": d.label}]
    session.commit()

    def upload(name, body, key, chain, options, **kwargs):
        nonlocal uploaded_label
        label = options[0]["value"]
        uploaded_label = label
        calls.append(label)
        # A separate connection verifies a real commit before external delivery.
        with database.db.engine.connect() as connection:
            cert_id = connection.execute(
                select([Certificate.id]).where(Certificate.body == new_body)
            ).scalar()
            assert cert_id is not None
            rows = connection.execute(
                select(
                    [
                        certificate_pending_destination_associations.c.destination_id,
                    ]
                ).where(
                    certificate_pending_destination_associations.c.certificate_id
                    == cert_id
                )
            )
            pending_ids = {row[0] for row in rows}
            assert destinations[failed_index].id in pending_ids
        if failing and failure_mode == "upload" and label == failing_label:
            raise RuntimeError("simulated COA unavailable")

    plugin.upload.side_effect = upload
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
        extensions={"sub_alt_names": {"names": [x509.DNSName("example.com")]}},
    )
    with (
        patch.object(service, "create_certificate_roles", return_value=[]),
        patch.object(plugins, "get", return_value=plugin),
        patch.object(database, "commit", side_effect=commit),
        patch.object(
            service, "mint", return_value=(new_body, SAN_CERT_KEY, None, "order", None)
        ) as mint,
    ):
        if entry_point == "acme":
            with (
                patch.dict(app.config, ACME_DISABLE_AUTORESOLVE=True),
                patch.object(
                    service,
                    "mint",
                    return_value=(None, SAN_CERT_KEY, None, "order", CSR_STR),
                ),
            ):
                pending = service.create(**data)
        with pytest.raises(
            RuntimeError, match="Do not reissue another certificate"
        ) as error:
            if pending is not None:
                pending_service.create_certificate(
                    pending,
                    dict(body=new_body, chain=None, external_id="order"),
                    user,
                )
            else:
                getattr(service, entry_point)(**data)

        saved = Certificate.query.filter_by(body=new_body).one()
        saved_id = saved.id
        assert f"certificate ID {saved.id}" in str(error.value)
        assert {d.id for d in saved.pending_destinations} == {
            destinations[failed_index].id
        }
        assert {d.id for d in saved.destinations} == destination_ids - {
            destinations[failed_index].id
        }
        assert old.notify
        assert old not in service.get_all_pending_reissue()
        assert calls == [d.label for d in destinations]
        if pending is not None:
            assert pending.resolved and pending.resolved_cert_id == saved_id

        # An unrelated commit cannot erase the remaining delivery target.
        session.add(CertificateFactory(body=renewal_material[0], chain=None))
        session.commit()
        session.expire_all()
        assert {d.id for d in saved.pending_destinations} == {
            destinations[failed_index].id
        }

        failing = False
        calls.clear()
        with (
            patch.object(cli, "get_all_pending_reissue", return_value=[]),
            patch.object(cli.identity_changed, "send"),
        ):
            cli.reissue(None, False, True)
        session.expire_all()
        assert saved.pending_destinations == []
        assert {d.id for d in saved.destinations} == destination_ids
        assert not old.notify
        assert calls == [failing_label]
        assert Certificate.query.filter_by(body=new_body).one().id == saved_id
        assert mint.call_count == (1 if entry_point == "create" else 0)

        calls.clear()
        with (
            patch.object(cli, "get_all_pending_reissue", return_value=[]),
            patch.object(cli.identity_changed, "send"),
        ):
            cli.reissue(None, False, True)
        assert calls == []


def test_reissue_dry_run_does_not_retry_delivery(app):
    with (
        patch.object(cli, "validate_certificate", return_value=None),
        patch.object(cli, "get_all_pending_reissue", return_value=[]),
        patch.object(cli, "retry_pending_renewal_uploads") as retry,
        patch.object(cli.metrics, "send"),
    ):
        cli.reissue(None, False, False)
        retry.assert_not_called()


def test_failed_delivery_retry_does_not_skip_other_renewals(app):
    certificate = object()
    with (
        patch.object(cli, "validate_certificate", return_value=None),
        patch.object(cli.identity_changed, "send"),
        patch.object(cli, "retry_pending_renewal_uploads", return_value=1) as retry,
        patch.object(cli, "get_all_pending_reissue", return_value=[certificate]),
        patch.object(cli, "request_reissue", return_value=True) as request,
        patch.object(cli.metrics, "send"),
    ):
        with pytest.raises(RuntimeError, match="Certificate reissuance failed"):
            cli.reissue(None, False, True)
        retry.assert_called_once_with()
        request.assert_called_once_with(certificate, False, True)


@pytest.mark.parametrize("state", ["deleted", "revoked", "expired", "replaced", "disabled"])
def test_retry_never_uploads_retired_or_superseded_material(
    session, renewal_material, state
):
    cert = CertificateFactory(body=renewal_material[0], chain=None, rotation=True)
    cert.pending_destinations = [DestinationFactory(options=[])]
    if state == "deleted":
        cert.deleted = True
    elif state == "revoked":
        cert.status = "revoked"
    elif state == "expired":
        cert.not_after = datetime.utcnow() - timedelta(days=1)
    elif state == "disabled":
        cert.rotation = False
    else:
        newer = CertificateFactory(body=renewal_material[1], chain=None)
        newer.replaces = [cert]
    session.commit()
    with patch.object(service, "upload_saved_renewal") as upload:
        assert service.retry_pending_renewal_uploads() == 0
        upload.assert_not_called()
    # Leave no active pending fixture for later test cases.
    cert.pending_destinations = []
    session.commit()


def test_pending_delivery_is_not_reissued_even_when_due_or_grouped(
    session, renewal_material
):
    policy = RotationPolicyFactory(days=30)
    group = "[rotation-group:delivery-pending]"
    cert = CertificateFactory(
        body=renewal_material[0],
        chain=None,
        rotation=True,
        rotation_policy=policy,
        description=group,
    )
    cert.pending_destinations = [DestinationFactory(options=[])]
    peer = CertificateFactory(
        body=renewal_material[0],
        chain=None,
        rotation=True,
        rotation_policy=policy,
        description=group,
    )
    session.commit()
    candidates = service.get_all_pending_reissue()
    assert peer in candidates
    assert cert not in candidates
    cert.pending_destinations = []
    session.commit()


def test_interrupted_delivery_keeps_unattempted_targets(
    app,
    session,
    authority,
    renewal_material,
):
    class WorkerStopped(BaseException):
        pass

    user = UserFactory()
    old = CertificateFactory(body=renewal_material[0], chain=None, notify=True)
    destinations = [DestinationFactory(options=[]) for _ in range(3)]
    session.commit()
    plugin = Mock(requires_key=True)
    plugin.upload.side_effect = WorkerStopped()
    with (
        patch.object(plugins, "get", return_value=plugin),
        patch.object(service, "create_certificate_roles", return_value=[]),
    ):
        with pytest.raises(WorkerStopped):
            service.upload(
                body=renewal_material[1],
                private_key=SAN_CERT_KEY,
                chain=None,
                owner=user.email,
                creator=user,
                authority=authority,
                replaces=[old],
                destinations=destinations,
                rotation=True,
            )
        session.rollback()
        saved = Certificate.query.filter_by(body=renewal_material[1]).one()
        assert saved.destinations == []
        assert {d.id for d in saved.pending_destinations} == {
            d.id for d in destinations
        }
        assert old.notify
        plugin.upload.side_effect = None
        assert service.retry_pending_renewal_uploads() == 0
        assert {d.id for d in saved.destinations} == {d.id for d in destinations}
        assert not old.notify


def test_pending_delivery_migration_round_trip():
    path = (
        Path(__file__).parents[1]
        / "migrations"
        / "versions"
        / "6db35e8b7d24_pending_renewal_destinations.py"
    )
    spec = importlib.util.spec_from_file_location("pending_deliveries_migration", path)
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    engine = sa.create_engine("sqlite:///:memory:")
    try:
        with engine.begin() as connection:
            metadata = sa.MetaData()
            for name in ("certificates", "destinations"):
                sa.Table(name, metadata, sa.Column("id", sa.Integer, primary_key=True))
            metadata.create_all(connection)
            with patch.object(
                migration, "op", Operations(MigrationContext.configure(connection))
            ):
                migration.upgrade()
                table = "certificate_pending_destination_associations"
                inspector = sa.inspect(connection)
                assert table in inspector.get_table_names()
                assert set(
                    inspector.get_pk_constraint(table)["constrained_columns"]
                ) == {
                    "certificate_id",
                    "destination_id",
                }
                assert len(inspector.get_foreign_keys(table)) == 2
                migration.downgrade()
                assert set(sa.inspect(connection).get_table_names()) == {
                    "certificates",
                    "destinations",
                }
    finally:
        engine.dispose()
