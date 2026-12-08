import pytest

from lemur.sources.views import *  # noqa

from .vectors import (
    VALID_ADMIN_API_TOKEN,
    VALID_ADMIN_HEADER_TOKEN,
    VALID_USER_HEADER_TOKEN,
    WILDCARD_CERT_STR,
    WILDCARD_CERT_KEY,
)


def validate_source_schema(client):
    from lemur.sources.schemas import SourceInputSchema

    input_data = {
        "label": "exampleSource",
        "options": {},
        "plugin": {"slug": "aws-source"},
    }

    data, errors = SourceInputSchema().load(input_data)
    assert not errors


def test_create_certificate(user, source):
    from lemur.sources.service import certificate_create

    with pytest.raises(Exception):
        certificate_create({}, source)

    data = {
        "body": WILDCARD_CERT_STR,
        "private_key": WILDCARD_CERT_KEY,
        "owner": "bob@example.com",
        "creator": user["user"],
    }

    cert = certificate_create(data, source)
    assert cert.notifications


def test_sync_endpoints(session):
    from unittest import mock
    from lemur.endpoints import service as endpoint_service
    from lemur.sources import service as source_service
    from lemur.tests.factories import EndpointFactory, SourceFactory, CertificateFactory
    from lemur.plugins.lemur_aws.plugin import AWSSourcePlugin

    source_service.plugins.register(AWSSourcePlugin)
    source = SourceFactory()
    source.plugin_name = "aws-source"

    crt1 = CertificateFactory()
    crt2 = CertificateFactory()
    crt3 = CertificateFactory()
    existing_endpoint = EndpointFactory(
        name="test-lb-4", dnsname="test4.example.com", port=443, active=False
    )
    existing_endpoint.primary_certificate = crt1
    existing_endpoint.source = source
    undiscovered_endpoint = EndpointFactory(active=False, source=source)
    session.commit()

    with mock.patch.object(
        AWSSourcePlugin,
        "get_endpoints",
        return_value=[
            dict(
                name="test-lb-1",
                dnsname="test1.example.com",
                type="elbv2",
                port=443,
                policy=dict(
                    name="none",
                    ciphers=[],
                ),
                primary_certificate=dict(
                    name=crt1.name,
                    path="/fakecrt1",
                    registry_type="iam",
                ),
                sni_certificates=[
                    dict(
                        name=crt2.name,
                        path="/fakecrt2",
                        registry_type="iam",
                    )
                ],
            ),
            dict(
                name="test-lb-2",
                dnsname="test2.example.com",
                type="elbv2",
                port=443,
                policy=dict(
                    name="none",
                    ciphers=[],
                ),
                certificate_name=crt2.name,
                certificate_path="/fakecrt2",
                registry_type="iam",
            ),
            dict(
                name="test-lb-3",
                dnsname="test3.example.com",
                type="elbv2",
                port=443,
                policy=dict(
                    name="none",
                    ciphers=[],
                ),
                sni_certificates=[
                    dict(
                        name=crt1.name,
                        path="/fakecrt1",
                        registry_type="iam",
                    ),
                    dict(
                        name=crt2.name,
                        path="/fakecrt2",
                        registry_type="iam",
                    ),
                ],
                registry_type="iam",
            ),
            dict(
                name="test-lb-4",
                dnsname="test4.example.com",
                type="elbv2",
                port=443,
                policy=dict(
                    name="none",
                    ciphers=[],
                ),
                primary_certificate=dict(
                    name=crt2.name,
                    path="/fakecrt2",
                    registry_type="iam",
                ),
                sni_certificates=[
                    dict(
                        name=crt3.name,
                        path="/fakecrt3",
                        registry_type="iam",
                    )
                ],
                registry_type="iam",
            ),
        ],
    ):
        new, updated, updated_by_hash = source_service.sync_endpoints(source)

    assert new == 3
    assert updated == 1
    assert updated_by_hash == 0

    ep1 = endpoint_service.get_by_name("test-lb-1")
    assert ep1.name == "test-lb-1"
    assert ep1.primary_certificate.name == crt1.name
    assert len(ep1.sni_certificates) == 1
    assert ep1.sni_certificates[0].name == crt2.name

    ep2 = endpoint_service.get_by_name("test-lb-2")
    assert ep2.name == "test-lb-2"
    assert ep2.primary_certificate.name == crt2.name
    assert len(ep2.sni_certificates) == 0

    ep3 = endpoint_service.get_by_name("test-lb-3")
    assert ep3.name == "test-lb-3"
    assert ep3.primary_certificate is None
    assert len(ep3.sni_certificates) == 2
    assert ep3.sni_certificates[0].name == crt1.name
    assert ep3.sni_certificates[1].name == crt2.name

    ep4 = endpoint_service.get_by_name("test-lb-4")
    assert ep4.id == existing_endpoint.id
    assert ep4.active is True
    assert ep4.primary_certificate.name == crt2.name
    assert len(ep4.sni_certificates) == 1
    assert ep4.sni_certificates[0].name == crt3.name
    session.refresh(undiscovered_endpoint)
    assert undiscovered_endpoint.active is False


@pytest.mark.parametrize(
    "token,status",
    [
        (VALID_USER_HEADER_TOKEN, 404),
        (VALID_ADMIN_HEADER_TOKEN, 404),
        (VALID_ADMIN_API_TOKEN, 404),
        ("", 401),
    ],
)
def test_source_get(client, source_plugin, token, status):
    assert (
        client.get(api.url_for(Sources, source_id=43543), headers=token).status_code
        == status
    )


@pytest.mark.parametrize(
    "token,status",
    [
        (VALID_USER_HEADER_TOKEN, 405),
        (VALID_ADMIN_HEADER_TOKEN, 405),
        (VALID_ADMIN_API_TOKEN, 405),
        ("", 405),
    ],
)
def test_source_post_(client, token, status):
    assert (
        client.post(
            api.url_for(Sources, source_id=1), data={}, headers=token
        ).status_code
        == status
    )


@pytest.mark.parametrize(
    "token,status",
    [
        (VALID_USER_HEADER_TOKEN, 403),
        (VALID_ADMIN_HEADER_TOKEN, 400),
        (VALID_ADMIN_API_TOKEN, 400),
        ("", 401),
    ],
)
def test_source_put(client, token, status):
    assert (
        client.put(
            api.url_for(Sources, source_id=1), data={}, headers=token
        ).status_code
        == status
    )


@pytest.mark.parametrize(
    "token,status",
    [
        (VALID_USER_HEADER_TOKEN, 403),
        (VALID_ADMIN_HEADER_TOKEN, 200),
        (VALID_ADMIN_API_TOKEN, 200),
        ("", 401),
    ],
)
def test_source_delete(client, token, status):
    assert (
        client.delete(api.url_for(Sources, source_id=1), headers=token).status_code
        == status
    )


@pytest.mark.parametrize(
    "token,status",
    [
        (VALID_USER_HEADER_TOKEN, 405),
        (VALID_ADMIN_HEADER_TOKEN, 405),
        (VALID_ADMIN_API_TOKEN, 405),
        ("", 405),
    ],
)
def test_source_patch(client, token, status):
    assert (
        client.patch(
            api.url_for(Sources, source_id=1), data={}, headers=token
        ).status_code
        == status
    )


@pytest.mark.parametrize(
    "token,status",
    [
        (VALID_USER_HEADER_TOKEN, 200),
        (VALID_ADMIN_HEADER_TOKEN, 200),
        (VALID_ADMIN_API_TOKEN, 200),
        ("", 401),
    ],
)
def test_sources_list_get(client, source_plugin, token, status):
    assert client.get(api.url_for(SourcesList), headers=token).status_code == status


@pytest.mark.parametrize(
    "token,status",
    [
        (VALID_USER_HEADER_TOKEN, 403),
        (VALID_ADMIN_HEADER_TOKEN, 400),
        (VALID_ADMIN_API_TOKEN, 400),
        ("", 401),
    ],
)
def test_sources_list_post(client, token, status):
    assert (
        client.post(api.url_for(SourcesList), data={}, headers=token).status_code
        == status
    )


@pytest.mark.parametrize(
    "token,status",
    [
        (VALID_USER_HEADER_TOKEN, 405),
        (VALID_ADMIN_HEADER_TOKEN, 405),
        (VALID_ADMIN_API_TOKEN, 405),
        ("", 405),
    ],
)
def test_sources_list_put(client, token, status):
    assert (
        client.put(api.url_for(SourcesList), data={}, headers=token).status_code
        == status
    )


@pytest.mark.parametrize(
    "token,status",
    [
        (VALID_USER_HEADER_TOKEN, 405),
        (VALID_ADMIN_HEADER_TOKEN, 405),
        (VALID_ADMIN_API_TOKEN, 405),
        ("", 405),
    ],
)
def test_sources_list_delete(client, token, status):
    assert client.delete(api.url_for(SourcesList), headers=token).status_code == status


@pytest.mark.parametrize(
    "token,status",
    [
        (VALID_USER_HEADER_TOKEN, 405),
        (VALID_ADMIN_HEADER_TOKEN, 405),
        (VALID_ADMIN_API_TOKEN, 405),
        ("", 405),
    ],
)
def test_sources_list_patch(client, token, status):
    assert (
        client.patch(api.url_for(SourcesList), data={}, headers=token).status_code
        == status
    )


def _endpoint_payload(name, dnsname, certificate_name):
    return dict(
        name=name,
        dnsname=dnsname,
        type="cloudfront",
        port=443,
        policy=dict(name="cloudfront-none", ciphers=[]),
        primary_certificate=dict(
            name=certificate_name, path="/cloudfront/", registry_type="iam"
        ),
    )


@pytest.mark.parametrize(
    "syncing_type,owner_plugin,owner_type,owner_active,taken_over",
    [
        # An 'all' source leaves endpoints owned by another active AWS source alone.
        ("all", "aws-source", "cloudfront", True, False),
        ("all", "aws-source", "all", True, False),
        # An unset endpointType discovers everything, so it yields the same way.
        (None, "aws-source", "elb", True, False),
        # It picks up endpoints whose owner is inactive or not an AWS IAM source.
        ("all", "aws-source", "cloudfront", False, True),
        ("all", "test-source", None, True, True),
        # Dedicated sources keep their existing last-writer-wins behavior.
        ("cloudfront", "aws-source", "all", True, True),
    ],
)
def test_sync_endpoints_all_source_ownership(
    session, syncing_type, owner_plugin, owner_type, owner_active, taken_over
):
    from unittest import mock
    from lemur.endpoints import service as endpoint_service
    from lemur.sources import service as source_service
    from lemur.tests.factories import EndpointFactory, SourceFactory, CertificateFactory
    from lemur.plugins.lemur_aws.plugin import AWSSourcePlugin

    source_service.plugins.register(AWSSourcePlugin)
    syncing = SourceFactory(
        plugin_name="aws-source",
        options=[{"name": "endpointType", "value": syncing_type}],
    )
    owner = SourceFactory(
        plugin_name=owner_plugin,
        active=owner_active,
        options=[{"name": "endpointType", "value": owner_type}],
    )
    crt = CertificateFactory()
    suffix = f"{syncing_type}-{owner_plugin}-{owner_type}-{owner_active}"
    owned_name, new_name = f"owned-{suffix}", f"new-{suffix}"
    owned = EndpointFactory(
        name=owned_name, dnsname=f"{owned_name}.cloudfront.net", port=443, source=owner
    )
    owned.primary_certificate = crt
    session.commit()

    with mock.patch.object(
        AWSSourcePlugin,
        "get_endpoints",
        return_value=[
            _endpoint_payload(owned_name, f"{owned_name}.cloudfront.net", crt.name),
            _endpoint_payload(new_name, f"{new_name}.cloudfront.net", crt.name),
        ],
    ):
        new, updated, _ = source_service.sync_endpoints(syncing)

    assert new == 1
    assert updated == (1 if taken_over else 0)
    assert endpoint_service.get_by_name(new_name).source_id == syncing.id
    session.refresh(owned)
    assert owned.source_id == (syncing.id if taken_over else owner.id)


def test_aws_destination_creates_source_discovering_all_endpoints(app):
    from copy import deepcopy
    from unittest import mock
    from lemur.plugins.base import plugins
    from lemur.plugins.lemur_aws.plugin import AWSDestinationPlugin, AWSSourcePlugin
    from lemur.plugins.utils import get_plugin_option, set_plugin_option
    from lemur.sources import service as source_service

    options = deepcopy(AWSDestinationPlugin.options)
    set_plugin_option("accountNumber", "123456789012", options)
    set_plugin_option("path", "/cloudfront/", options)
    destination = mock.Mock(
        plugin_name=AWSDestinationPlugin.slug,
        label="us7.prod.dog-aws-cloudfront",
        description="RUM browser intake",
        options=options,
    )
    plugin_by_slug = {
        AWSDestinationPlugin.slug: AWSDestinationPlugin(),
        AWSSourcePlugin.slug: AWSSourcePlugin(),
    }

    with (
        mock.patch.object(plugins, "get", side_effect=lambda slug: plugin_by_slug[slug]),
        mock.patch.object(source_service, "get_all", return_value=[]),
        mock.patch.object(source_service, "create") as create,
    ):
        assert source_service.add_destination_to_sources(destination) is True

    source_options = create.call_args.kwargs["options"]
    assert create.call_args.kwargs["plugin_name"] == "aws-source"
    assert get_plugin_option("endpointType", source_options) is None
    assert get_plugin_option("accountNumber", source_options) == "123456789012"
    assert get_plugin_option("path", source_options) == "/cloudfront/"

    source = AWSSourcePlugin()
    with (
        mock.patch.object(source, "get_load_balancers", return_value=["lb"]),
        mock.patch.object(source, "get_distributions", return_value=["distribution"]),
    ):
        assert source.get_endpoints(source_options) == ["lb", "distribution"]
