import boto3
import pytest
from moto import mock_sts, mock_s3, mock_ec2, mock_elb, mock_elbv2, mock_acm
from unittest import mock


def test_get_certificates(app):
    from lemur.plugins.base import plugins

    p = plugins.get("aws-s3")
    assert p


@mock_sts()
@mock_s3()
def test_upload_acme_token(app):
    from lemur.common.utils import check_validation
    from lemur.plugins.base import plugins
    from lemur.plugins.lemur_aws.s3 import get

    bucket = "public-bucket"
    account = "123456789012"
    prefix = "some-path/more-path/"
    token_content = "Challenge"
    token_name = "TOKEN"
    token_path = ".well-known/acme-challenge/" + token_name

    additional_options = [
        {
            "name": "bucket",
            "value": bucket,
            "type": "str",
            "required": True,
            "validation": check_validation(r"[0-9a-z.-]{3,63}"),
            "helpMessage": "Must be a valid S3 bucket name!",
        },
        {
            "name": "accountNumber",
            "type": "str",
            "value": account,
            "required": True,
            "validation": check_validation(r"[0-9]{12}"),
            "helpMessage": "A valid AWS account number with permission to access S3",
        },
        {
            "name": "region",
            "type": "str",
            "default": "us-east-1",
            "required": False,
            "helpMessage": "Region bucket exists",
            "available": ["us-east-1", "us-west-2", "eu-west-1"],
        },
        {
            "name": "encrypt",
            "type": "bool",
            "value": False,
            "required": False,
            "helpMessage": "Enable server side encryption",
            "default": True,
        },
        {
            "name": "prefix",
            "type": "str",
            "value": prefix,
            "required": False,
            "helpMessage": "Must be a valid S3 object prefix!",
        },
    ]

    s3_client = boto3.client("s3")
    s3_client.create_bucket(Bucket=bucket)
    p = plugins.get("aws-s3")

    response = p.upload_acme_token(
        token_path=token_path,
        token_content=token_content,
        token=token_content,
        options=additional_options,
    )
    assert response

    response = get(
        bucket_name=bucket,
        prefixed_object_name=prefix + token_name,
        encrypt=False,
        account_number=account,
    )

    # put data, and getting the same data
    assert response == token_content

    response = p.delete_acme_token(
        token_path=token_path, options=additional_options, account_number=account
    )
    assert response


@mock_sts()
@mock_acm()
@mock_elb()
@mock_ec2()
@mock_elbv2()
@pytest.mark.parametrize("certificate_type", ["iam", "acm"])
def test_get_all_elb_and_elbv2s(app, aws_credentials, certificate_type):
    from copy import deepcopy
    from lemur.plugins.lemur_aws import elb as lemur_elb
    from lemur.plugins.base import plugins
    from lemur.plugins.utils import set_plugin_option

    acm_client = boto3.client("acm", region_name="us-east-1")
    acm_request_response = acm_client.request_certificate(
        DomainName="test.example.com",
        DomainValidationOptions=[
            {"DomainName": "test.example.com", "ValidationDomain": "test.example.com"},
        ],
    )
    arn1 = acm_request_response["CertificateArn"]
    cert_name1 = arn1.split("/")[-1]
    acm_request_response = acm_client.request_certificate(
        DomainName="test2.example.com",
        DomainValidationOptions=[
            {
                "DomainName": "test2.example.com",
                "ValidationDomain": "test2.example.com",
            },
        ],
    )
    arn2 = acm_request_response["CertificateArn"]
    cert_name2 = arn2.split("/")[-1]
    if certificate_type == "iam":
        arn1 = f"arn:aws:iam::123456789012:server-certificate/{cert_name1}"
        arn2 = f"arn:aws:iam::123456789012:server-certificate/{cert_name2}"
    client = boto3.client("elb", region_name="us-east-1")

    client.create_load_balancer(
        LoadBalancerName="example-lb",
        Listeners=[
            {
                "Protocol": "string",
                "LoadBalancerPort": 443,
                "InstanceProtocol": "tcp",
                "InstancePort": 5443,
                "SSLCertificateId": arn1,
            }
        ],
    )

    ec2 = boto3.resource("ec2", region_name="us-east-1")
    elbv2 = boto3.client("elbv2", region_name="us-east-1")
    vpc = ec2.create_vpc(CidrBlock="10.0.1.0/24")
    subnet1 = ec2.create_subnet(
        VpcId=vpc.id, CidrBlock="10.0.1.128/25", AvailabilityZone="us-east-1b"
    )
    elbv2.create_load_balancer(
        Name="test-lbv2",
        Subnets=[
            subnet1.id,
        ],
    )
    lb_arn = lemur_elb.get_load_balancer_arn_from_endpoint(
        "test-lbv2", account_number="123456789012", region="us-east-1"
    )
    target_group_arn = elbv2.create_target_group(
        Name="a-target", Protocol="HTTPS", Port=443, VpcId=vpc.id
    ).get("TargetGroups")[0]["TargetGroupArn"]
    listener = elbv2.create_listener(
        LoadBalancerArn=lb_arn,
        Protocol="HTTPS",
        Port=1443,
        Certificates=[{"CertificateArn": arn2}],
        DefaultActions=[{"Type": "forward", "TargetGroupArn": target_group_arn}],
    )

    aws_source = plugins.get("aws-source")
    options = deepcopy(aws_source.options)
    set_plugin_option("accountNumber", "123456789012", options)
    set_plugin_option("endpointType", "elb", options)
    set_plugin_option("regions", "us-east-1", options)

    # Note: required because mocking describe_listener_certificates API call not yet supported by moto.
    with mock.patch.object(
        lemur_elb,
        "describe_listener_certificates_v2",
        return_value={
            "Certificates": [
                {
                    "CertificateArn": arn2,
                    "IsDefault": True,
                },
                {
                    "CertificateArn": arn1,
                    "IsDefault": False,
                },
            ]
        },
    ):
        elbs = aws_source.get_endpoints(options)
        assert lemur_elb.describe_listener_certificates_v2.called

    if certificate_type == "acm":
        assert elbs == []
        return

    elb_map = {}
    for elb in elbs:
        elb_map[elb["name"]] = elb
    assert elb_map["example-lb"]["primary_certificate"]["name"] == cert_name1
    assert elb_map["example-lb"]["primary_certificate"]["registry_type"] == "iam"
    assert elb_map["example-lb"]["port"] == 443
    assert elb_map["test-lbv2"]["primary_certificate"]["name"] == cert_name2
    assert elb_map["test-lbv2"]["primary_certificate"]["registry_type"] == "iam"
    assert elb_map["test-lbv2"]["sni_certificates"][0]["name"] == cert_name1
    assert elb_map["test-lbv2"]["sni_certificates"][0]["registry_type"] == "iam"
    assert elb_map["test-lbv2"]["port"] == 1443


@pytest.mark.parametrize("partition", ["aws", "aws-us-gov", "aws-cn"])
@pytest.mark.parametrize("protocol", ["HTTPS", "TLS"])
@pytest.mark.parametrize("acm_primary", [False, True])
def test_iam_discovery_skips_acm_on_mixed_listener(partition, protocol, acm_primary):
    from lemur.plugins.lemur_aws import elb as lemur_elb
    from lemur.plugins.lemur_aws.plugin import get_elb_endpoints_v2

    certificates = [
        {"CertificateArn": f"arn:{partition}:iam::123456789012:server-certificate/primary",
         "IsDefault": not acm_primary},
        {"CertificateArn": f"arn:{partition}:acm:us-east-1:123456789012:certificate/test",
         "IsDefault": acm_primary},
        {"CertificateArn": f"arn:{partition}:iam::123456789012:server-certificate/sni",
         "IsDefault": False},
    ]
    with mock.patch.object(lemur_elb, "describe_listeners_v2", return_value={
        "Listeners": [{"ListenerArn": "listener", "Protocol": protocol,
                       "Port": 443, "SslPolicy": None}],
    }), mock.patch.object(lemur_elb, "describe_listener_certificates_v2", return_value={
        "Certificates": certificates,
    }):
        endpoints = get_elb_endpoints_v2("123456789012", "us-east-1", {
            "LoadBalancerArn": "lb", "LoadBalancerName": "test", "DNSName": "test.example.com",
        })

    if acm_primary:
        assert endpoints == []
    else:
        assert len(endpoints) == 1
        assert endpoints[0]["primary_certificate"]["name"] == "primary"
        assert [c["name"] for c in endpoints[0]["sni_certificates"]] == ["sni"]


def test_get_elb_endpoints_v2_skips_gwlb_listeners():
    from lemur.plugins.lemur_aws import elb as lemur_elb
    from lemur.plugins.lemur_aws.plugin import get_elb_endpoints_v2

    with mock.patch.object(
        lemur_elb,
        "describe_listeners_v2",
        return_value={
            "Listeners": [
                {
                    "ListenerArn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/gwy/gwlb/1/2",
                    "Protocol": "GENEVE",
                    "Port": None,
                    "SslPolicy": None,
                }
            ]
        },
    ), mock.patch.object(lemur_elb, "describe_listener_certificates_v2") as mock_certs:
        endpoints = get_elb_endpoints_v2(
            "123456789012",
            "us-east-1",
            {"LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/gwy/gwlb/1", "LoadBalancerName": "gwlb", "DNSName": "gwlb.us-east-1.elb.amazonaws.com"},
        )

    assert not mock_certs.called
    assert endpoints == []


def test_replace_sni_certificate_uses_old_certificate_path(app):
    from copy import deepcopy

    from lemur.plugins.base import plugins
    from lemur.plugins.lemur_aws import elb as lemur_elb
    from lemur.plugins.utils import set_plugin_option

    aws_source = plugins.get("aws-source")
    options = deepcopy(aws_source.options)
    set_plugin_option("accountNumber", "123456789012", options)

    old_cert = mock.Mock(name="old_cert")
    old_cert.name = "old-cert"
    new_cert = mock.Mock(name="new_cert")
    new_cert.name = "new-cert"
    endpoint = mock.Mock(
        name="endpoint",
        type="elbv2",
        registry_type="iam",
        port=443,
        dnsname="example.us-east-1.elb.amazonaws.com",
        source=mock.Mock(options=options),
        certificates_assoc=[
            mock.Mock(certificate=old_cert, primary=False, path="cloudfront")
        ],
    )
    endpoint.name = "example"

    with mock.patch.object(
        lemur_elb,
        "get_listener_arn_from_endpoint",
        return_value="listener-arn",
    ), mock.patch.object(
        lemur_elb, "add_listener_certificates_v2"
    ) as add_cert, mock.patch.object(
        lemur_elb, "remove_listener_certificates_v2"
    ) as remove_cert:
        aws_source.replace_sni_certificate(endpoint, old_cert, new_cert)

    add_cert.assert_called_once_with(
        account_number="123456789012",
        region="us-east-1",
        listener_arn="listener-arn",
        certificates=[
            {
                "CertificateArn": "arn:aws:iam::123456789012:server-certificate/new-cert"
            }
        ],
    )
    remove_cert.assert_called_once_with(
        account_number="123456789012",
        region="us-east-1",
        listener_arn="listener-arn",
        certificates=[
            {
                "CertificateArn": "arn:aws:iam::123456789012:server-certificate/cloudfront/old-cert"
            }
        ],
    )


def _aws_source_options(endpoint_type):
    from copy import deepcopy
    from lemur.plugins.base import plugins
    from lemur.plugins.utils import set_plugin_option

    options = deepcopy(plugins.get("aws-source").options)
    set_plugin_option("accountNumber", "123456789012", options)
    set_plugin_option("endpointType", endpoint_type, options)
    return options


@pytest.mark.parametrize(
    "endpoint_type,expected",
    [
        (None, ["lb", "distribution"]),
        ("elb", ["lb"]),
        ("cloudfront", ["distribution"]),
        ("all", ["lb", "distribution"]),
        ("none", []),
    ],
)
def test_get_endpoints_dispatches_on_endpoint_type(app, endpoint_type, expected):
    from lemur.plugins.lemur_aws.plugin import AWSSourcePlugin

    source = AWSSourcePlugin()
    with (
        mock.patch.object(source, "get_load_balancers", return_value=["lb"]),
        mock.patch.object(source, "get_distributions", return_value=["distribution"]),
    ):
        assert source.get_endpoints(_aws_source_options(endpoint_type)) == expected


@pytest.mark.parametrize("endpoint_type", ["cloudfront", "all", None])
def test_get_endpoints_aborts_when_cloudfront_discovery_fails(app, endpoint_type):
    from lemur.plugins.lemur_aws import plugin as aws_plugin

    source = aws_plugin.AWSSourcePlugin()
    with (
        mock.patch.object(source, "get_load_balancers", return_value=["lb"]),
        mock.patch.object(aws_plugin.iam, "get_certificate_id_to_arn", return_value={}),
        mock.patch.object(
            aws_plugin.cloudfront,
            "get_all_distributions",
            side_effect=RuntimeError("throttled"),
        ),
        mock.patch.object(aws_plugin.metrics, "send") as send,
    ):
        with pytest.raises(RuntimeError, match="throttled"):
            source.get_endpoints(_aws_source_options(endpoint_type))

    send.assert_called_once_with(
        "source_sync_fail",
        "counter",
        1,
        metric_tags={"source": "123456789012/cloudfront"},
    )


@pytest.mark.parametrize("endpoint_type", ["elb", "all", None])
@pytest.mark.parametrize(
    "failing_call,tag",
    [("get_all_elbs", "classic"), ("get_all_elbs_v2", "elbv2")],
)
def test_get_endpoints_aborts_when_load_balancer_discovery_fails(
    app, endpoint_type, failing_call, tag
):
    from lemur.plugins.lemur_aws import plugin as aws_plugin

    source = aws_plugin.AWSSourcePlugin()
    options = _aws_source_options(endpoint_type)
    next(o for o in options if o["name"] == "regions")["value"] = "us-east-1,eu-west-1"
    healthy = mock.Mock(return_value=[])
    failing = mock.Mock(side_effect=RuntimeError("denied"))
    calls = {"get_all_elbs": healthy, "get_all_elbs_v2": healthy}
    calls[failing_call] = failing

    with (
        mock.patch.object(aws_plugin.elb, "get_all_elbs", calls["get_all_elbs"]),
        mock.patch.object(aws_plugin.elb, "get_all_elbs_v2", calls["get_all_elbs_v2"]),
        mock.patch.object(aws_plugin.cloudfront, "get_all_distributions", return_value=[]),
        mock.patch.object(aws_plugin.iam, "get_certificate_id_to_arn", return_value={}),
        mock.patch.object(aws_plugin.metrics, "send") as send,
    ):
        with pytest.raises(RuntimeError, match="denied"):
            source.get_endpoints(options)

    # Stops at the first failing region instead of skipping it.
    assert failing.call_count == 1
    send.assert_called_once_with(
        "source_sync_fail",
        "counter",
        1,
        metric_tags={"source": f"123456789012/us-east-1/{tag}"},
    )
