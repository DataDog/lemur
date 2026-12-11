import importlib.util
import json
from pathlib import Path

from lemur.certificates.models import Certificate
from lemur.rotation_groups import service as rotation_group_service
from lemur.rotation_groups.models import RotationGroup
from lemur.tests.factories import CertificateFactory
from lemur.tests.vectors import (
    INTERMEDIATE_CERT_STR,
    SAN_CERT_KEY,
    SAN_CERT_STR,
    VALID_ADMIN_HEADER_TOKEN,
)


def load_migration():
    path = Path(__file__).parent.parent / "migrations" / "versions" / "74d6c0b001a8_rotation_groups.py"
    spec = importlib.util.spec_from_file_location("rotation_groups_migration", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def replacement(**kwargs):
    # Like certificate_service.create/upload: replaces is passed to the constructor.
    # (CertificateFactory adds replaces after construction, so it can't exercise this.)
    return Certificate(
        body=SAN_CERT_STR,
        chain=INTERMEDIATE_CERT_STR,
        private_key=SAN_CERT_KEY,
        owner="joe@example.com",
        **kwargs,
    )


def test_replacement_inherits_the_rotation_group(session):
    group = RotationGroup(name="edge-test-inherit")
    old = CertificateFactory(rotation_group=group)
    session.flush()

    new = replacement(name="rg-test-inherit-replacement", replaces=[old])
    session.add(new)
    session.flush()

    assert new.rotation_group is group
    assert set(group.certificates) == {old, new}


def test_explicit_group_is_kept_on_creation(session):
    old_group = RotationGroup(name="edge-test-old")
    new_group = RotationGroup(name="edge-test-new")
    old = CertificateFactory(rotation_group=old_group)
    session.flush()

    new = replacement(
        name="rg-test-explicit-replacement", replaces=[old], rotation_group=new_group
    )
    session.add(new)
    session.flush()

    assert new.rotation_group is new_group


def test_deleting_a_group_keeps_its_certificates(session):
    certificate = CertificateFactory(rotation_group=RotationGroup(name="edge-test-delete"))
    session.commit()

    rotation_group_service.delete(certificate.rotation_group.id)
    session.expire_all()

    assert certificate.rotation_group is None


def test_mismatches_report_tags_without_a_matching_table_group(session):
    group = RotationGroup(name="edge-test-match")
    matching = CertificateFactory(description="[rotation-group:edge-test-match]", rotation_group=group)
    tag_only = CertificateFactory(description="[rotation-group:edge-test-tag-only]")
    session.flush()

    found = rotation_group_service.mismatches()

    assert (tag_only.id, "edge-test-tag-only", None) in found
    assert all(certificate_id != matching.id for certificate_id, _, _ in found)


def test_migration_backfill_creates_groups_from_tags(session):
    rsa = CertificateFactory(description="Reissued by Lemur for cert ID 1, [rotation-group:edge-test-bf]")
    ecc = CertificateFactory(description="[dc-bootstrap:x] [rotation-group:edge-test-bf]")
    other = CertificateFactory(description="[rotation-group:edge-test-bf2]")
    untagged = CertificateFactory(description="ordinary certificate")
    session.flush()

    load_migration().backfill_from_tags(session.connection())
    session.expire_all()

    assert rsa.rotation_group.name == "edge-test-bf"
    assert ecc.rotation_group is rsa.rotation_group
    assert other.rotation_group.name == "edge-test-bf2"
    assert untagged.rotation_group is None


def test_rotation_group_api_round_trip(client, session):
    rsa = CertificateFactory()
    ecc = CertificateFactory()
    session.commit()

    created = client.post(
        "/api/1/rotation_groups",
        data=json.dumps({"name": "edge-test-api", "certificates": [{"id": rsa.id}]}),
        headers=VALID_ADMIN_HEADER_TOKEN,
    )
    assert created.status_code == 200, created.json
    group_id = created.json["id"]
    assert [member["id"] for member in created.json["certificates"]] == [rsa.id]

    updated = client.put(
        f"/api/1/rotation_groups/{group_id}",
        data=json.dumps(
            {"name": "edge-test-api", "certificates": [{"id": rsa.id}, {"id": ecc.id}]}
        ),
        headers=VALID_ADMIN_HEADER_TOKEN,
    )
    assert updated.status_code == 200, updated.json
    assert sorted(member["id"] for member in updated.json["certificates"]) == sorted([rsa.id, ecc.id])

    listed = client.get("/api/1/rotation_groups", headers=VALID_ADMIN_HEADER_TOKEN)
    assert listed.status_code == 200
    assert any(item["name"] == "edge-test-api" for item in listed.json["items"])

    shown = client.get(f"/api/1/certificates/{rsa.id}", headers=VALID_ADMIN_HEADER_TOKEN)
    assert shown.json["rotationGroup"] == {"id": group_id, "name": "edge-test-api"}

    deleted = client.delete(f"/api/1/rotation_groups/{group_id}", headers=VALID_ADMIN_HEADER_TOKEN)
    assert deleted.status_code == 200
    assert client.get(f"/api/1/rotation_groups/{group_id}", headers=VALID_ADMIN_HEADER_TOKEN).status_code == 404
