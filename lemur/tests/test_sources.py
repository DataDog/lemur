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


def test_sync_endpoints_preserves_source_on_update(session):
    """CLOUDR-1927 (A): a matched (dnsname, port) endpoint must NOT have its
    source reassigned to whichever source synced last."""
    from unittest import mock
    from lemur.endpoints import service as endpoint_service
    from lemur.sources import service as source_service
    from lemur.tests.factories import EndpointFactory, SourceFactory, CertificateFactory
    from lemur.plugins.lemur_aws.plugin import AWSSourcePlugin

    source_a = SourceFactory()
    source_a.plugin_name = "aws-source"
    source_b = SourceFactory()
    source_b.plugin_name = "aws-source"

    crt = CertificateFactory()
    existing_endpoint = EndpointFactory(
        name="test-lb-4", dnsname="test4.example.com", port=443
    )
    existing_endpoint.primary_certificate = crt
    existing_endpoint.source = source_a
    session.commit()

    with mock.patch.object(
        AWSSourcePlugin,
        "get_endpoints",
        return_value=[
            dict(
                name="test-lb-4",
                dnsname="test4.example.com",
                type="elbv2",
                port=443,
                policy=dict(name="none", ciphers=[]),
                primary_certificate=dict(
                    name=crt.name,
                    path="/fakecrt",
                    registry_type="iam",
                ),
                sni_certificates=[],
                registry_type="iam",
            ),
        ],
    ):
        new, updated, updated_by_hash = source_service.sync_endpoints(source_b)

    assert new == 0
    assert updated == 1

    ep = endpoint_service.get_by_name("test-lb-4")
    assert ep.source_id == source_a.id
    assert ep.source_id != source_b.id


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
    assert get_plugin_option("endpointType", source_options) == "all"
    assert get_plugin_option("accountNumber", source_options) == "123456789012"
    assert get_plugin_option("path", source_options) == "/cloudfront/"

    source = AWSSourcePlugin()
    with (
        mock.patch.object(source, "get_load_balancers", return_value=["lb"]),
        mock.patch.object(source, "get_distributions", return_value=["distribution"]),
    ):
        assert source.get_endpoints(source_options) == ["lb", "distribution"]
