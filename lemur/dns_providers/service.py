import json

from flask import current_app

from lemur import database
from lemur.dns_providers.models import DnsProvider
from lemur.logs import service as log_service


def render(args):
    """
    Helper that helps us render the REST Api responses.
    :param args:
    :return:
    """
    filt = args.pop("filter", None)
    query = database.session_query(DnsProvider)

    if filt:
        terms = filt.split(";")
        if len(terms) == 2 and terms[1]:
            query = database.filter(query, DnsProvider, terms)

    return database.sort_and_page(query, DnsProvider, args)


def get(dns_provider_id):
    provider = database.get(DnsProvider, dns_provider_id)
    return provider


def get_all_dns_providers():
    """
    Retrieves all dns providers within Lemur.

    :return:
    """
    return DnsProvider.query.all()


def get_friendly(dns_provider_id):
    """
    Retrieves a dns provider by its lemur assigned ID.

    :param dns_provider_id: Lemur assigned ID
    :rtype: DnsProvider
    :return:
    """
    dns_provider = get(dns_provider_id)
    if not dns_provider:
        return None
    dns_provider_friendly = {
        "name": dns_provider.name,
        "description": dns_provider.description,
        "providerType": dns_provider.provider_type,
        "options": dns_provider.options,
        "credentials": dns_provider.credentials,
    }

    if dns_provider.provider_type == "route53":
        dns_provider_friendly["account_id"] = json.loads(dns_provider.credentials).get(
            "account_id"
        )
    return dns_provider_friendly


def delete(dns_provider_id):
    """
    Deletes a DNS provider.

    :param dns_provider_id: Lemur assigned ID
    """
    dns_provider = get(dns_provider_id)
    if dns_provider:
        log_service.audit_log(
            "delete_dns_provider", dns_provider.name, "Deleting the DNS provider"
        )
        database.delete(dns_provider)


def get_types():
    provider_config = current_app.config.get(
        "ACME_DNS_PROVIDER_TYPES",
        {
            "items": [
                {
                    "name": "route53",
                    "requirements": [
                        {
                            "name": "account_id",
                            "type": "int",
                            "required": True,
                            "helpMessage": "AWS Account number",
                        }
                    ],
                },
                {
                    "name": "azure",
                    "requirements": [
                        {
                            "name": "subscription_id",
                            "type": "str",
                            "required": True,
                            "helpMessage": "Azure subscription ID",
                        },
                        {
                            "name": "authenticationMethod",
                            "type": "select",
                            "value": "hashicorpVault",
                            "required": True,
                            "available": ["hashicorpVault", "azureApp"],
                            "helpMessage": "Authentication method to use",
                        },
                        {
                            "name": "azureTenant",
                            "type": "str",
                            "required": True,
                            "helpMessage": "Azure tenant ID",
                        },
                        {
                            "name": "azureAppID",
                            "type": "str",
                            "required": False,
                            "helpMessage": "Required for azureApp authentication",
                        },
                        {
                            "name": "azurePassword",
                            "type": "str",
                            "required": False,
                            "helpMessage": "Required for azureApp authentication",
                        },
                        {
                            "name": "hashicorpVaultMountPoint",
                            "type": "str",
                            "required": False,
                            "helpMessage": "Required for hashicorpVault authentication",
                        },
                        {
                            "name": "hashicorpVaultRoleName",
                            "type": "str",
                            "required": False,
                            "helpMessage": "Required for hashicorpVault authentication",
                        },
                    ],
                },
                {
                    "name": "gcp",
                    "requirements": [
                        {
                            "name": "projectID",
                            "type": "str",
                            "required": True,
                            "helpMessage": "GCP Project ID",
                        },
                        {
                            "name": "authenticationMethod",
                            "type": "select",
                            "value": "vault",
                            "required": True,
                            "available": ["vault", "serviceAccountToken"],
                            "helpMessage": "Authentication method to use",
                        },
                        {
                            "name": "vaultMountPoint",
                            "type": "str",
                            "required": False,
                            "helpMessage": "Required for Vault authentication",
                        },
                        {
                            "name": "serviceAccountTokenPath",
                            "type": "str",
                            "required": False,
                            "helpMessage": "Required for service account authentication",
                        },
                    ],
                },
                {
                    "name": "cloudflare",
                    "requirements": [
                        {
                            "name": "email",
                            "type": "str",
                            "required": True,
                            "helpMessage": "Cloudflare Email",
                        },
                        {
                            "name": "key",
                            "type": "str",
                            "required": True,
                            "helpMessage": "Cloudflare Key",
                        },
                    ],
                },
                {"name": "dyn"},
                {"name": "nsone"},
                {"name": "ultradns"},
                {"name": "powerdns"},
            ]
        },
    )
    if not provider_config:
        raise Exception("No DNS Provider configuration specified.")
    provider_config["total"] = len(provider_config.get("items"))
    return provider_config


def update(dns_provider_id, data):
    """
    Updates an existing DNS provider.

    :param dns_provider_id: Lemur assigned ID
    :param data: dict with name, description, provider_type
    :rtype: DnsProvider
    """
    dns_provider = get(dns_provider_id)
    if not dns_provider:
        return None

    before = _dns_provider_snapshot(dns_provider)
    old_credentials = dns_provider.credentials
    provider_name = data.get("name")
    credentials = {}
    for item in data.get("provider_type", {}).get("requirements", []):
        credentials[item["name"]] = item["value"]

    dns_provider.name = provider_name
    dns_provider.description = data.get("description")
    dns_provider.provider_type = data.get("provider_type", {}).get("name")
    dns_provider.credentials = json.dumps(credentials)

    log_service.audit_log(
        "update_dns_provider",
        provider_name,
        "Updated DNS provider: name={name}, description={description}, provider_type={provider_type}".format(
            name=provider_name,
            description=data.get("description"),
            provider_type=data.get("provider_type", {}).get("name"),
        ),
        changes=_dns_provider_changes(before, old_credentials, dns_provider),
    )
    return database.update(dns_provider)


def _dns_provider_snapshot(dns_provider):
    return {
        "name": dns_provider.name,
        "description": dns_provider.description,
        "provider_type": dns_provider.provider_type,
    }


def _dns_provider_changes(before, old_credentials, dns_provider):
    changes = log_service.diff(before, _dns_provider_snapshot(dns_provider))
    # Only say whether credentials changed, never their values.
    if dns_provider.credentials != old_credentials:
        changes["credentials"] = "changed"
    return changes


def set_domains(dns_provider, domains):
    """
    Increments pending certificate attempt counter and updates it in the database.
    """
    dns_provider.domains = domains
    database.update(dns_provider)
    return dns_provider


def create(data):
    provider_name = data.get("name")

    credentials = {}
    for item in data.get("provider_type", {}).get("requirements", []):
        credentials[item["name"]] = item["value"]
    dns_provider = DnsProvider(
        name=provider_name,
        description=data.get("description"),
        provider_type=data.get("provider_type").get("name"),
        credentials=json.dumps(credentials),
    )
    created = database.create(dns_provider)

    log_service.audit_log(
        "create_dns_provider", provider_name, "Created new DNS provider"
    )
    return created.id
