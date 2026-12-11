"""
.. module: lemur.logs.service
    :platform: Unix
    :synopsis: This module contains all of the services level functions used to
    administer logs in Lemur
    :copyright: (c) 2018 by Netflix Inc., see AUTHORS for more
    :license: Apache, see LICENSE for more details.
.. moduleauthor:: Kevin Glisson <kglisson@netflix.com>
"""

from flask import current_app, g, has_request_context, request

from lemur import database
from lemur.logs.models import Log
from lemur.users.models import User
from lemur.certificates.models import Certificate


def _actor(user=None):
    """Who did it: the user, plus the API key and application when called with an API key."""
    user = user or getattr(g, "current_user", None)
    actor = {"email": user.email if user else "LEMUR"}
    for key, attribute in (("api_key", "caller_api_key"), ("application", "caller_application")):
        value = getattr(g, attribute, None)
        if value:
            actor[key] = value
    return actor


def _request_details():
    """How it was done: HTTP method, path and client addresses, when inside a request.

    X-Forwarded-For is logged as received, not interpreted: its first entry can be set by the
    client, so picking one value as "the" client IP would be misleading.
    """
    if not has_request_context():
        return {}
    return {
        "method": request.method,
        "path": request.path,
        "forwarded_for": request.headers.get("X-Forwarded-For"),
        "remote_addr": request.remote_addr,
        "user_agent": request.headers.get("User-Agent"),
    }


def _plain_list(value):
    return isinstance(value, list) and all(isinstance(item, (str, int, float)) for item in value)


def diff(before, after):
    """Field-level changes between two snapshots. Lists are reported as added/removed."""
    changes = {}
    for key in sorted(set(before) | set(after)):
        old = before.get(key)
        new = after.get(key)
        if old == new:
            continue
        if _plain_list(old) and _plain_list(new):
            changes[key] = {
                "added": sorted(set(new) - set(old)),
                "removed": sorted(set(old) - set(new)),
            }
        else:
            changes[key] = {"from": old, "to": new}
    return changes


def certificate_snapshot(certificate):
    """The human-editable fields of a certificate, as plain values."""
    return {
        "owner": certificate.owner,
        "description": certificate.description,
        "notify": certificate.notify,
        "rotation": certificate.rotation,
        "rotation_policy": getattr(certificate.rotation_policy, "name", None),
        "destinations": sorted(d.label for d in certificate.destinations),
        "notifications": sorted(n.label for n in certificate.notifications),
        "roles": sorted(r.name for r in certificate.roles),
    }


def plugin_options_snapshot(plugin_name, options):
    """Option values with credentials left out (same filtering as the read-only API views)."""
    from lemur.plugins.utils import redact_plugin_options

    try:
        visible = redact_plugin_options(plugin_name, options)
    except Exception:
        # Unknown plugin: record which options exist, never their values.
        return {option.get("name"): "<not shown>" for option in options or [] if isinstance(option, dict)}
    return {option.get("name"): option.get("value") for option in visible if isinstance(option, dict)}


def plugin_object_snapshot(plugin_object, **extra):
    """Label, plugin, description and one key per visible option, for destinations, sources
    and notifications."""
    snapshot = {
        "label": plugin_object.label,
        "plugin": plugin_object.plugin_name,
        "description": plugin_object.description,
    }
    options = plugin_options_snapshot(plugin_object.plugin_name, plugin_object.options)
    for name, value in options.items():
        snapshot[f"options.{name}"] = value
    snapshot.update(extra)
    return snapshot


def create(user, type, certificate=None, changes=None, context=None):
    """
    Creates logs a given action.

    :param user:
    :param type:
    :param certificate:
    :param changes: field-level diff, see diff()
    :param context: extra facts about the action, e.g. the revocation reason
    :return:
    """
    log_data = {
        "function": "lemur-audit",
        "action": type,
        "user": user.email,
        "certificate": certificate.name,
        "actor": _actor(user),
        "target": {"type": "certificate", "id": certificate.id, "name": certificate.name},
        "request": _request_details(),
        "outcome": "success",
    }
    if changes:
        log_data["changes"] = changes
    if context:
        log_data["context"] = context
    # format before August 2021: f"[lemur-audit] action: {type}, user: {user.email}, certificate: {certificate.name}."
    current_app.logger.info(log_data)

    view = Log(user_id=user.id, log_type=type, certificate_id=certificate.id)
    database.add(view)
    database.commit()


def audit_log(action, entity, message, changes=None, outcome="success"):
    """
    Logs given action
    :param action: The action being logged e.g. assign_role, create_role etc
    :param entity: The entity undergoing the action e.g. name of the role
    :param message: Additional info e.g. Role being assigned to user X
    :param changes: field-level diff, see diff()
    :param outcome: "success", or "denied" for a refused attempt
    :return:
    """

    user = g.current_user.email if hasattr(g, "current_user") else "LEMUR"
    log_data = {
        "function": "lemur-audit",
        "action": action,
        "user": user,
        "entity": entity,
        "details": message,
        "actor": _actor(),
        "request": _request_details(),
        "outcome": outcome,
    }
    if changes:
        log_data["changes"] = changes
    # format before August 2021: f"[lemur-audit] action: {action}, user: {user}, entity: {entity}, details: {message}"
    current_app.logger.info(log_data)


def get_all():
    """
    Retrieve all logs from the database.

    :return:
    """
    query = database.session_query(Log)
    return database.find_all(query, Log, {}).all()


def render(args):
    """
    Helper that paginates and filters data when requested
    through the REST Api

    :param args:
    :return:
    """
    query = database.session_query(Log)

    filt = args.pop("filter")

    if filt:
        terms = filt.split(";")

        if "certificate.name" in terms:
            sub_query = database.session_query(Certificate.id).filter(
                Certificate.name.ilike("%{0}%".format(terms[1]))
            )

            query = query.filter(Log.certificate_id.in_(sub_query))

        elif "user.email" in terms:
            sub_query = database.session_query(User.id).filter(
                User.email.ilike("%{0}%".format(terms[1]))
            )

            query = query.filter(Log.user_id.in_(sub_query))

        else:
            query = database.filter(query, Log, terms)

    return database.sort_and_page(query, Log, args)
