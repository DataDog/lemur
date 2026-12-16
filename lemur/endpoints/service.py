"""
.. module: lemur.endpoints.service
    :platform: Unix
    :synopsis: This module contains all of the services level functions used to
    administer endpoints in Lemur
    :copyright: (c) 2018 by Netflix Inc., see AUTHORS for more
    :license: Apache, see LICENSE for more details.
.. moduleauthor:: Kevin Glisson <kglisson@netflix.com>

"""

import arrow
from flask import current_app

from sqlalchemy import func, or_
from sqlalchemy.orm import joinedload

from lemur import database
from lemur.common.utils import truthiness
from lemur.certificates.models import Certificate
from lemur.endpoints.models import (
    Endpoint,
    EndpointsCertificates,
    EndpointDnsAlias,
    Policy,
    Cipher,
)
from lemur.sources.models import Source
from lemur.extensions import metrics
from lemur.logs import service as log_service

COA_SOURCE_PLUGIN = "coa-source"


def get_all():
    """
    Get all endpoints that are currently in Lemur.

    :rtype : List
    :return:
    """
    query = database.session_query(Endpoint)
    return database.find_all(query, Endpoint, {}).all()


def get(endpoint_id):
    """
    Retrieves an endpoint given it's ID

    :param endpoint_id:
    :return:
    """
    return database.get(Endpoint, endpoint_id)


def set_active(endpoint_id, active):
    endpoint = get(endpoint_id)
    if endpoint is None:
        return None
    if endpoint.active != active:
        # Preserve date_created, which otherwise has an ORM onupdate default.
        database.session_query(Endpoint).filter(Endpoint.id == endpoint.id).update(
            {Endpoint.active: active, Endpoint.date_created: Endpoint.date_created}
        )
        database.commit()
        action = "reactivate" if active else "deactivate"
        log_service.audit_log(
            f"{action}_endpoint", endpoint.name, f"{action.capitalize()}d endpoint {endpoint.id}"
        )
    else:
        current_app.logger.debug("Endpoint %s already has active=%s; no-op", endpoint.id, active)
    return {"id": endpoint.id, "active": active}


def get_by_name(name):
    """
    Retrieves an endpoint given it's name.

    :param name:
    :return:
    """
    return database.get(Endpoint, name, field="name")


def get_by_name_and_source(name, source):
    """
    Retrieves an endpoint by it's name and source.
    :param name:
    :param source:
    :return:
    """
    return (
        database.session_query(Endpoint)
        .filter(Endpoint.name == name)
        .filter(Endpoint.source.has(Source.label == source))
        .scalar()
    )


def get_by_dnsname(dnsname):
    """
    Retrieves an endpoint given it's name.

    :param dnsname:
    :return:
    """
    return database.get(Endpoint, dnsname, field="dnsname")


def get_by_dnsname_and_port(dnsname, port, source=None):
    """
    Retrieves and endpoint by it's dnsname and port.

    Without `source`, this is the original lookup over all endpoints.

    With `source`, the lookup is limited to rows of the same kind as the synced source.
    A COA (`coa-source`) sync only sees COA rows. A newer release can store one COA row
    per source for the same dnsname and port; then the row with the lowest id is returned
    and a warning is logged, instead of raising MultipleResultsFound and aborting the sync.
    Every other plugin never sees COA rows and keeps the original behavior, including
    MultipleResultsFound for its own duplicate rows.

    :param dnsname:
    :param port:
    :param source: the Source object being synced, if any
    :return:
    """
    query = Endpoint.query.filter(Endpoint.dnsname == dnsname).filter(Endpoint.port == port)
    if source is None:
        return query.scalar()

    if source.plugin_name == COA_SOURCE_PLUGIN:
        rows = (
            query.join(Endpoint.source)
            .filter(Source.plugin_name == COA_SOURCE_PLUGIN)
            .order_by(Endpoint.id)
            .limit(2)
            .all()
        )
        if len(rows) > 1:
            current_app.logger.warning(
                "Multiple COA endpoints for dnsname %s and port %s, using endpoint id %s",
                dnsname, port, rows[0].id,
            )
        return rows[0] if rows else None

    return (
        query.outerjoin(Endpoint.source)
        .filter(or_(Endpoint.source_id.is_(None), Source.plugin_name != COA_SOURCE_PLUGIN))
        .scalar()
    )


def get_by_dedupe_key(dnsname, port, source, name):
    """
    Retrieves the endpoint that a COA source sync uses to find an existing endpoint.
    The key has four values: dnsname, port, source and name.

    COA reports the same dnsname (the certificate CN) and port 443 for one Vault path
    in every data center, with one source for each data center (CLOUDR-1927). The source
    and the name keep these endpoints apart, so each data center has its own row.

    If more than one row has the same four values (a duplicate), the function returns
    the row with the lowest id and writes a warning.

    :param dnsname: the dnsname that the source plugin reports
    :param port: the port that the source plugin reports
    :param source: the Source object that is synced
    :param name: the name that the source plugin reports (for example a Vault path)
    :return: the endpoint, or None if there is no match
    """
    rows = (
        Endpoint.query.filter(Endpoint.dnsname == dnsname)
        .filter(Endpoint.port == port)
        .filter(Endpoint.source_id == source.id)
        .filter(Endpoint.name == name)
        .order_by(Endpoint.id)
        .all()
    )

    if len(rows) > 1:
        current_app.logger.warning(
            "Duplicate endpoints for dnsname {0}, port {1}, source id {2} and name {3}: "
            "using endpoint id {4}, ignoring endpoint ids {5}".format(
                dnsname, port, source.id, name, rows[0].id, [row.id for row in rows[1:]]
            )
        )
    return rows[0] if rows else None


def get_by_source(source_label):
    """
    Retrieves all endpoints for a given source.
    :param source_label:
    :return:
    """
    return Endpoint.query.filter(Endpoint.source.label == source_label).all()  # noqa


def get_all_pending_rotation():
    """
    Retrieves all endpoints which have certificates deployed
    that have been replaced.
    :return:
    """
    return Endpoint.query.filter(
        Endpoint.certificates.any(Certificate.replaced.any())
    ).all()


def get_all_pending_rotation_by_source(source_label):
    """
    Retrieves all endpoints for a given source which have certificates deployed
    that have been replaced.
    :return:
    """
    return (
        Endpoint.query.join(Endpoint.certificates_assoc)
        .join(EndpointsCertificates.certificate)
        .filter(Certificate.replaced.any())
        .filter(Endpoint.source.has(label=source_label))
        .all()
    )


def create(**kwargs):
    """
    Creates a new endpoint.
    :param kwargs:
    :return:
    """
    primary_certificate = kwargs.pop("primary_certificate", None)
    sni_certificates = kwargs.pop("sni_certificates", [])
    if "aliases" in kwargs:
        kwargs["aliases"] = [
            EndpointDnsAlias(alias=name) for name in kwargs.get("aliases")
        ]

    endpoint = Endpoint(**kwargs)

    if primary_certificate:
        endpoint.primary_certificate = primary_certificate["certificate"]
        endpoint.set_certificate_path(
            certificate=endpoint.primary_certificate, path=primary_certificate["path"]
        )
    for sni_certificate in sni_certificates:
        endpoint.add_sni_certificate(
            certificate=sni_certificate["certificate"], path=sni_certificate["path"]
        )

    database.create(endpoint)
    metrics.send(
        "endpoint_added",
        "counter",
        1,
        metric_tags={"source": endpoint.source.label, "type": endpoint.type},
    )
    return endpoint


def get_or_create_policy(**kwargs):
    policy = database.get(Policy, kwargs["name"], field="name")

    if not policy:
        policy = Policy(**kwargs)
        database.create(policy)

    return policy


def get_or_create_cipher(**kwargs):
    cipher = database.get(Cipher, kwargs["name"], field="name")

    if not cipher:
        cipher = Cipher(**kwargs)
        database.create(cipher)

    return cipher


def update(endpoint_id, **kwargs):
    endpoint = database.get(Endpoint, endpoint_id)
    primary_certificate = kwargs.pop("primary_certificate", None)
    sni_certificates = kwargs.pop("sni_certificates", [])

    if primary_certificate:
        endpoint.primary_certificate = primary_certificate["certificate"]
        endpoint.set_certificate_path(
            certificate=endpoint.primary_certificate, path=primary_certificate["path"]
        )
    endpoint.sni_certificates = []
    for crt in sni_certificates:
        endpoint.add_sni_certificate(crt["certificate"], crt["path"])

    endpoint.policy = kwargs["policy"]
    endpoint.source = kwargs["source"]
    endpoint.registry_type = kwargs["registry_type"]
    endpoint.active = True

    existing_alias = {}
    for e in endpoint.aliases:
        existing_alias[e.alias] = e
    endpoint.aliases = []
    if "aliases" in kwargs:
        for name in kwargs["aliases"]:
            if name in existing_alias:
                endpoint.aliases.append(existing_alias[name])
            else:
                endpoint.aliases.append(EndpointDnsAlias(alias=name))

    endpoint.last_updated = arrow.utcnow()
    metrics.send(
        "endpoint_updated",
        "counter",
        1,
        metric_tags={"source": endpoint.source.label, "type": endpoint.type},
    )

    database.update(endpoint)
    return endpoint


def render(args):
    """
    Helper that helps us render the REST Api responses.
    :param args:
    :return:
    """
    query = (
        database.session_query(Endpoint)
        .options(joinedload(Endpoint.certificates_assoc))
        .options(joinedload(Endpoint.source))
    )
    filt = args.pop("filter")

    if filt:
        terms = filt.split(";")
        term = "%{0}%".format(terms[1])
        if "active" in filt:  # this is really weird but strcmp seems to not work here??
            query = query.filter(Endpoint.active == truthiness(terms[1]))
        elif "port" in filt:
            if terms[1] != "null":  # ng-table adds 'null' if a number is removed
                query = query.filter(Endpoint.port == terms[1])
        elif "ciphers" in filt:
            query = query.filter(Cipher.name == terms[1])
        elif "source" in filt:
            query = query.filter(Endpoint.source.has(Source.label.like(term.lower())))
        else:
            query = database.filter(query, Endpoint, terms)

        if terms[0] == "name":
            alias_query = Endpoint.query.filter(
                Endpoint.aliases.any(EndpointDnsAlias.alias.ilike(f"%{terms[1]}%"))
            )
            query = query.union(alias_query)

    return database.sort_and_page(query, Endpoint, args)


def stats(**kwargs):
    """
    Helper that defines some useful statistics about endpoints.

    :param kwargs:
    :return:
    """
    attr = getattr(Endpoint, kwargs.get("metric"))
    query = database.db.session.query(attr, func.count(attr))

    items = query.group_by(attr).all()

    keys = []
    values = []
    for key, count in items:
        keys.append(key)
        values.append(count)

    return {"labels": keys, "values": values}
