"""
.. module: lemur.rotation_groups.service
    :platform: unix
    :synopsis: Manage rotation groups: certificates renewed together in the same scheduled run.
    :license: Apache, see LICENSE for more details.
"""

import re

from lemur import database
from lemur.certificates.models import Certificate
from lemur.rotation_groups.models import RotationGroup

# Legacy membership: a [rotation-group:<name>] tag in the certificate description. Read alongside
# rotation_group_id until every group lives in the table.
TAG_PATTERN = re.compile(r"\[rotation-group:([^\[\]\s]+)\]")


def tag_name(description):
    """The group name from a legacy description tag, or None."""
    match = TAG_PATTERN.search(description or "")
    return match.group(1) if match else None


def get(group_id):
    return database.get(RotationGroup, group_id)


def get_by_name(name):
    return database.get(RotationGroup, name, field="name")


def get_all():
    return RotationGroup.query.all()


def create(name, description=None, certificates=None):
    group = RotationGroup(name=name, description=description)
    group.certificates = certificates or []
    return database.create(group)


def update(group_id, name, description=None, certificates=None):
    group = get(group_id)
    group.name = name
    group.description = description
    if certificates is not None:
        group.certificates = certificates
    return database.update(group)


def delete(group_id):
    # Members keep existing; rotation_group_id is set to NULL by the foreign key.
    database.delete(get(group_id))


def render(args):
    filt = args.pop("filter", None)
    query = database.session_query(RotationGroup)
    if filt:
        terms = filt.split(";")
        query = database.filter(query, RotationGroup, terms)
    return database.sort_and_page(query, RotationGroup, args)


def mismatches():
    """Certificates whose description tag and rotation_group_id disagree, as
    (certificate id, tag group, table group) tuples. Used while both are read."""
    query = Certificate.query.filter(
        (Certificate.rotation_group_id.isnot(None))
        | (Certificate.description.contains("[rotation-group:"))
    )
    found = []
    for certificate in query:
        tagged = tag_name(certificate.description)
        stored = certificate.rotation_group.name if certificate.rotation_group else None
        if tagged and tagged != stored:
            found.append((certificate.id, tagged, stored))
    return found
