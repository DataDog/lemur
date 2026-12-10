from unittest.mock import Mock, patch

import pytest
import dns.exception

from azure.core.exceptions import ResourceNotFoundError
from azure.mgmt.dns.models import RecordSet, TxtRecord

from lemur.plugins.lemur_acme import azure

OPTIONS = {
    "subscription_id": "subscription-id",
    "authenticationMethod": "hashicorpVault",
    "azureTenant": "tenant-id",
    "hashicorpVaultMountPoint": "azure",
    "hashicorpVaultRoleName": "lemur",
}


POLLS_UNTIL_DEADLINE = azure.PROPAGATION_TIMEOUT // azure.POLL_INTERVAL + 1


class FakeClock:
    """Stands in for azure.time: sleep() advances monotonic() instead of waiting."""

    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


@patch("lemur.plugins.lemur_acme.azure.dnsutil.get_dns_records")
def test_wait_for_dns_change_reports_lookup_failure(mock_records):
    error = dns.exception.Timeout()
    mock_records.side_effect = error
    change_id = ("rg", "example.com", "_acme-challenge", "example.com", "token")
    clock = FakeClock()
    with patch("lemur.plugins.lemur_acme.azure.time", clock):
        with pytest.raises(RuntimeError, match="Azure DNS TXT lookup failed") as caught:
            azure.wait_for_dns_change(change_id, OPTIONS)
    assert caught.value.__cause__ is error
    assert mock_records.call_count == POLLS_UNTIL_DEADLINE
    assert clock.now >= azure.PROPAGATION_TIMEOUT


@patch("lemur.plugins.lemur_acme.azure.dnsutil.get_dns_records")
def test_wait_for_dns_change_recovers_from_lookup_failure(mock_records):
    mock_records.side_effect = [dns.exception.Timeout(), ["token"]]
    change_id = ("rg", "example.com", "_acme-challenge", "example.com", "token")
    with patch("lemur.plugins.lemur_acme.azure.time", FakeClock()):
        azure.wait_for_dns_change(change_id, OPTIONS)
    assert mock_records.call_count == 2


@patch("lemur.plugins.lemur_acme.azure.dnsutil.get_dns_records")
def test_wait_for_dns_change_clears_recovered_lookup_error(mock_records):
    responses = iter([dns.exception.Timeout()])

    def lookup(*args, **kwargs):
        response = next(responses, [])
        if isinstance(response, Exception):
            raise response
        return response

    mock_records.side_effect = lookup
    change_id = ("rg", "example.com", "_acme-challenge", "example.com", "token")
    with patch("lemur.plugins.lemur_acme.azure.time", FakeClock()):
        with pytest.raises(RuntimeError, match="Azure DNS TXT record did not propagate"):
            azure.wait_for_dns_change(change_id, OPTIONS)


@patch("lemur.plugins.lemur_acme.azure.dnsutil.get_dns_records")
def test_wait_for_dns_change_outlasts_a_cached_old_answer(mock_records):
    # The resolver keeps serving the old TXT set until its 300s TTL runs out.
    clock = FakeClock()

    def lookup(*args, **kwargs):
        if clock.now < 300:
            return ["old-token"]
        return ["old-token", "new-token"]

    mock_records.side_effect = lookup
    change_id = ("rg", "example.com", "_acme-challenge", "example.com", "new-token")
    with patch("lemur.plugins.lemur_acme.azure.time", clock):
        azure.wait_for_dns_change(change_id, OPTIONS)
    assert clock.now >= 300


def zone(name, resource_group):
    result = Mock()
    result.name = name
    result.id = (
        f"/subscriptions/subscription-id/resourceGroups/{resource_group}"
        f"/providers/Microsoft.Network/dnsZones/{name}"
    )
    return result


@patch("lemur.plugins.lemur_acme.azure._get_client")
def test_get_zones(mock_get_client):
    mock_get_client.return_value.zones.list.return_value = [
        zone("example.com", "example"),
        zone("sub.example.com", "sub"),
    ]

    assert azure.get_zones(OPTIONS) == ["example.com", "sub.example.com"]


@patch("lemur.plugins.lemur_acme.azure._get_client")
def test_create_txt_record_uses_most_specific_zone_and_preserves_records(
    mock_get_client,
):
    client = mock_get_client.return_value
    client.zones.list.return_value = [
        zone("example.com", "example"),
        zone("sub.example.com.", "sub"),
    ]
    client.record_sets.get.return_value = RecordSet(
        ttl=60, txt_records=[TxtRecord(value=["existing-token"])]
    )

    change_id = azure.create_txt_record(
        "_acme-challenge.test.sub.example.com", "new-token", OPTIONS
    )

    assert change_id == (
        "sub",
        "sub.example.com",
        "_acme-challenge.test",
        "_acme-challenge.test.sub.example.com",
        "new-token",
    )
    record_set = client.record_sets.create_or_update.call_args.args[4]
    assert record_set.ttl == 60
    assert [record.value for record in record_set.txt_records] == [
        ["existing-token"],
        ["new-token"],
    ]


@patch("lemur.plugins.lemur_acme.azure._get_client")
def test_create_txt_record_creates_missing_record_set(mock_get_client):
    client = mock_get_client.return_value
    client.zones.list.return_value = [zone("example.com", "example")]
    client.record_sets.get.side_effect = ResourceNotFoundError("missing")

    azure.create_txt_record("_acme-challenge.test.example.com", "new-token", OPTIONS)

    record_set = client.record_sets.create_or_update.call_args.args[4]
    assert record_set.ttl == 300
    assert [record.value for record in record_set.txt_records] == [["new-token"]]


@patch("lemur.plugins.lemur_acme.azure._get_client")
def test_delete_txt_record_preserves_other_values(mock_get_client):
    client = mock_get_client.return_value
    client.record_sets.get.return_value = RecordSet(
        ttl=60,
        txt_records=[
            TxtRecord(value=["old-token"]),
            TxtRecord(value=["other-token"]),
        ],
    )
    change_ids = [
        (
            "sub",
            "sub.example.com",
            "_acme-challenge.test",
            "_acme-challenge.test.sub.example.com",
            "old-token",
        )
    ]

    azure.delete_txt_record(
        change_ids,
        OPTIONS,
        "_acme-challenge.test.sub.example.com",
        "old-token",
    )

    record_set = client.record_sets.create_or_update.call_args.args[4]
    assert [record.value for record in record_set.txt_records] == [["other-token"]]
    client.record_sets.delete.assert_not_called()


@patch("lemur.plugins.lemur_acme.azure._get_client")
def test_delete_txt_record_deletes_empty_record_set(mock_get_client):
    client = mock_get_client.return_value
    client.record_sets.get.return_value = RecordSet(
        ttl=60, txt_records=[TxtRecord(value=["old-token"])]
    )
    change_ids = [
        (
            "sub",
            "sub.example.com",
            "_acme-challenge.test",
            "_acme-challenge.test.sub.example.com",
            "old-token",
        )
    ]

    azure.delete_txt_record(
        change_ids,
        OPTIONS,
        "_acme-challenge.test.sub.example.com",
        "old-token",
    )

    client.record_sets.delete.assert_called_once_with(
        "sub", "sub.example.com", "_acme-challenge.test", "TXT"
    )


@patch("lemur.plugins.lemur_acme.azure._get_client")
def test_delete_txt_record_accepts_single_change_tuple(mock_get_client):
    client = mock_get_client.return_value
    client.record_sets.get.return_value = RecordSet(
        ttl=60, txt_records=[TxtRecord(value=["old-token"])]
    )
    change_id = (
        "sub",
        "sub.example.com",
        "_acme-challenge.test",
        "_acme-challenge.test.sub.example.com",
        "old-token",
    )

    azure.delete_txt_record(
        change_id,
        OPTIONS,
        "_acme-challenge.test.sub.example.com",
        "old-token",
    )

    client.record_sets.delete.assert_called_once_with(
        "sub", "sub.example.com", "_acme-challenge.test", "TXT"
    )
    client.record_sets.create_or_update.assert_not_called()


@patch("lemur.plugins.lemur_acme.azure.dnsutil.get_dns_records")
@patch("lemur.plugins.lemur_acme.azure.dnsutil.get_authoritative_nameserver")
def test_wait_for_dns_change(mock_get_nameserver, mock_get_dns_records):
    mock_get_dns_records.side_effect = [[], ["new-token"]]
    change_id = (
        "sub",
        "sub.example.com",
        "_acme-challenge.test",
        "_acme-challenge.test.sub.example.com",
        "new-token",
    )
    clock = FakeClock()

    with patch("lemur.plugins.lemur_acme.azure.time", clock):
        azure.wait_for_dns_change(change_id, OPTIONS)

    mock_get_nameserver.assert_not_called()
    assert mock_get_dns_records.call_count == 2
    mock_get_dns_records.assert_called_with(
        "_acme-challenge.test.sub.example.com", "TXT", raise_errors=True
    )
    assert clock.sleeps == [azure.POLL_INTERVAL]


@patch("lemur.plugins.lemur_acme.azure.dnsutil.get_dns_records", return_value=[])
def test_wait_for_dns_change_stops_retrying(mock_get_dns_records):
    host = "_acme-challenge.test.sub.example.com"
    change_id = ("sub", "sub.example.com", "_acme-challenge.test", host, "new-token")
    clock = FakeClock()

    with patch("lemur.plugins.lemur_acme.azure.time", clock):
        with pytest.raises(RuntimeError, match="Azure DNS TXT record did not propagate"):
            azure.wait_for_dns_change(change_id, OPTIONS)

    assert mock_get_dns_records.call_count == POLLS_UNTIL_DEADLINE
    assert len(clock.sleeps) == POLLS_UNTIL_DEADLINE - 1
