import json
import logging
import re
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import g
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from lemur.auth.vault_jwt_auth import JWTAuthenticator
from lemur.readonly import views
from lemur.roles.models import Role
from lemur.tests.factories import RoleFactory, UserFactory

ISSUER = "https://identity.example/readonly"
READ_ONLY_CONFIG = (
    "READ_ONLY_API_ENABLED",
    "READ_ONLY_API_AUDIENCE",
    "READ_ONLY_API_ISSUERS",
    "READ_ONLY_API_ENVIRONMENT",
    "READ_ONLY_API_ACCOUNT",
    "READ_ONLY_API_ALLOWED_HOSTS",
)


def read_only_role(session):
    role = session.query(Role).filter(Role.name == "read-only").one_or_none()
    return role or RoleFactory(name="read-only")


@pytest.fixture
def readonly_account(session):
    account = UserFactory(roles=[read_only_role(session)])
    session.commit()
    return account


@pytest.fixture
def readonly_token(app, user, session, readonly_account, monkeypatch):
    session.commit()
    previous = {key: app.config.get(key) for key in READ_ONLY_CONFIG}
    app.config.update(
        READ_ONLY_API_ENABLED=True,
        READ_ONLY_API_AUDIENCE="certificate-reader",
        READ_ONLY_API_ISSUERS=[ISSUER],
        READ_ONLY_API_ENVIRONMENT="test",
        READ_ONLY_API_ACCOUNT=readonly_account.username,
        READ_ONLY_API_ALLOWED_HOSTS=["localhost"],
    )
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update(kid="test-key", use="sig", alg="RS256")
    monkeypatch.setattr(
        JWTAuthenticator,
        "_make_issuer_request",
        lambda self, issuer: ({"keys": [jwk]}, 3600),
    )
    monkeypatch.setattr(JWTAuthenticator, "_instances", {})

    def token(**overrides):
        claims = dict(
            iss=ISSUER,
            aud="certificate-reader",
            sub="human-id",
            email=user["user"].email,
            environment="test",
            iat=int(time.time()),
            exp=int(time.time()) + 300,
        )
        claims.update(overrides)
        return {
            "Authorization": "Bearer "
            + jwt.encode(claims, key, algorithm="RS256", headers={"kid": "test-key"})
        }

    yield token
    app.config.update(previous)


def test_disabled_by_default(app, client):
    app.config["READ_ONLY_API_ENABLED"] = False
    assert client.get("/api/1/readonly/session").status_code == 404


@pytest.mark.parametrize(
    "claims",
    [
        {"iss": "https://untrusted.example"},
        {"aud": "other"},
        {"environment": "other"},
        {"email": ""},
        {"sub": ""},
        {"exp": None},
        {"exp": 0},
    ],
)
def test_rejects_invalid_identity(client, readonly_token, claims):
    assert (
        client.get("/api/1/readonly/session", headers=readonly_token(**claims)).status_code == 401
    )


def test_requires_existing_active_account(client, readonly_token, user, session):
    assert client.get("/api/1/readonly/session").status_code == 401
    assert (
        client.get(
            "/api/1/readonly/session", headers=readonly_token(email="unknown@example.com")
        ).status_code
        == 403
    )
    user["user"].active = False
    session.commit()
    assert client.get("/api/1/readonly/session", headers=readonly_token()).status_code == 403


def test_metadata_search_pagination_and_detail(
    client, readonly_token, certificate, user, readonly_account
):
    headers = readonly_token()
    response = client.get("/api/1/readonly/session", headers=headers)
    assert response.status_code == 200
    assert response.json == {
        "email": user["user"].email,
        "actingAs": readonly_account.username,
        "readOnly": True,
    }
    assert response.headers["Cache-Control"] == "no-store"
    response = client.get(
        "/api/1/readonly/certificates", query_string={"query": certificate.cn}, headers=headers
    )
    assert response.status_code == 200
    assert certificate.id in [item["id"] for item in response.json["items"]]
    response = client.get("/api/1/readonly/certificates/{}".format(certificate.id), headers=headers)
    assert response.status_code == 200
    assert response.json["id"] == certificate.id
    assert not {"body", "chain", "csr", "privateKey", "user", "sources"} & response.json.keys()
    for destination in response.json["destinations"]:
        assert set(destination) == {"id", "label"}
    first_page = client.get("/api/1/readonly/certificates?count=1", headers=headers).json
    assert len(first_page["items"]) == 1
    next_page = client.get("/api/1/readonly/certificates?page=2&count=1", headers=headers).json
    assert next_page["total"] == first_page["total"]
    if next_page["items"]:
        assert next_page["items"][0]["id"] < first_page["items"][0]["id"]
    empty_page = first_page["total"] // 100 + 2
    assert (
        client.get(
            "/api/1/readonly/certificates",
            query_string={"page": empty_page, "count": 100},
            headers=headers,
        ).json["items"]
        == []
    )
    for suffix in ("?count=101", "?page=0", "?target=other", "?page=1&page=2"):
        assert (
            client.get("/api/1/readonly/certificates" + suffix, headers=headers).status_code == 400
        )


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
def test_rejects_mutation_methods(client, readonly_token, method):
    for path in ("session", "certificates", "certificates/1", "certificates/1/export"):
        response = client.open("/api/1/readonly/" + path, method=method, headers=readonly_token())
        assert response.status_code == 405


def test_credential_cannot_access_management_api(client, readonly_token):
    assert client.get("/api/1/certificates", headers=readonly_token()).status_code == 403
    assert (
        client.get(
            "/api/1/readonly/certificates/1/privateKey", headers=readonly_token()
        ).status_code
        == 404
    )


def test_database_rejects_even_accidental_writes(
    client, readonly_token, certificate, monkeypatch, user, session
):
    def accidental_write(_certificate):
        g.readonly_session.execute(text("UPDATE users SET active = false"))
        return {}

    monkeypatch.setattr(views, "metadata", accidental_write)
    response = client.get(
        "/api/1/readonly/certificates/{}".format(certificate.id), headers=readonly_token()
    )
    assert response.status_code == 500
    session.refresh(user["user"])
    assert user["user"].active


def test_acts_as_read_only_account_even_for_admin(
    app, client, readonly_token, readonly_account, certificate, session, monkeypatch, caplog
):
    admin = UserFactory(roles=[session.query(Role).filter(Role.name == "admin").one()])
    session.commit()
    headers = readonly_token(email=admin.email)
    response = client.get("/api/1/readonly/session", headers=headers)
    assert response.status_code == 200
    assert response.json["email"] == admin.email
    assert response.json["actingAs"] == readonly_account.username
    assert response.json["readOnly"] is True

    seen = []
    original = views.metadata

    def recording_metadata(item):
        seen.append(
            (g.current_user.username, sorted(role.name for role in g.current_user.roles))
        )
        return original(item)

    monkeypatch.setattr(views, "metadata", recording_metadata)
    # The application logger may not propagate to the root logger.
    app.logger.addHandler(caplog.handler)
    try:
        with caplog.at_level(logging.INFO, logger=app.logger.name):
            response = client.get(
                "/api/1/readonly/certificates/{}".format(certificate.id), headers=headers
            )
    finally:
        app.logger.removeHandler(caplog.handler)
    assert response.status_code == 200
    assert seen == [(readonly_account.username, ["read-only"])]
    messages = [record.getMessage() for record in caplog.records]
    assert any(
        admin.email in message and readonly_account.username in message
        for message in messages
    )
    assert not any(headers["Authorization"].split()[1] in message for message in messages)


@pytest.mark.parametrize("problem", ["extra-role", "own-role", "no-role", "inactive"])
def test_misconfigured_account_is_unavailable(
    client, readonly_token, readonly_account, session, problem
):
    if problem == "extra-role":
        readonly_account.roles.append(
            session.query(Role).filter(Role.name == "admin").first()
        )
    elif problem == "own-role":
        readonly_account.roles.append(RoleFactory(name=readonly_account.username))
    elif problem == "no-role":
        readonly_account.roles = []
    else:
        readonly_account.active = False
    session.commit()
    for path in ("session", "certificates"):
        response = client.get("/api/1/readonly/" + path, headers=readonly_token())
        assert response.status_code == 503


@pytest.mark.parametrize("account", [None, "", "missing-read-only-account", ["list"]])
def test_missing_account_is_unavailable(app, client, readonly_token, account):
    app.config["READ_ONLY_API_ACCOUNT"] = account
    assert client.get("/api/1/readonly/session", headers=readonly_token()).status_code == 503


def test_host_allowlist(app, client, readonly_token):
    headers = readonly_token()
    assert client.get("/api/1/readonly/session", headers=headers).status_code == 200
    assert (
        client.get(
            "/api/1/readonly/session", headers=headers, base_url="http://LOCALHOST:8443"
        ).status_code
        == 200
    )
    for base_url in ("http://other.example", "http://localhost.other.example"):
        for method in ("GET", "OPTIONS"):
            response = client.open(
                "/api/1/readonly/session", method=method, headers=headers, base_url=base_url
            )
            assert response.status_code == 404
    for hosts in (None, [], "localhost"):
        app.config["READ_ONLY_API_ALLOWED_HOSTS"] = hosts
        assert client.get("/api/1/readonly/session", headers=headers).status_code == 503


def test_read_only_session_rejects_writes(app, readonly_token, readonly_account, user, session):
    with app.test_request_context(
        "/api/1/readonly/session", headers=readonly_token(), base_url="http://localhost"
    ):
        assert app.preprocess_request() is None
        assert g.current_user.username == readonly_account.username
        with pytest.raises(DBAPIError, match="read-only transaction"):
            g.readonly_session.execute(text("UPDATE users SET active = false"))
    with app.test_request_context(
        "/api/1/readonly/session", headers=readonly_token(), base_url="http://localhost"
    ):
        assert app.preprocess_request() is None
        g.current_user.roles = []
        with pytest.raises(DBAPIError, match="read-only transaction"):
            g.readonly_session.flush()
    session.refresh(readonly_account)
    assert [role.name for role in readonly_account.roles] == ["read-only"]
    session.refresh(user["user"])
    assert user["user"].active


def test_every_readonly_route_is_get_only(app, client, readonly_token):
    rules = [rule for rule in app.url_map.iter_rules() if rule.endpoint.startswith("readonly.")]
    assert rules
    for rule in rules:
        assert rule.methods <= {"GET", "HEAD", "OPTIONS"}, rule.rule
        path = re.sub(r"<int:[^>]+>", "1", rule.rule)
        path = re.sub(r"<path:[^>]+>", "anything/else", path)
        assert "<" not in path, rule.rule
        for method in ("POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            response = client.open(path, method=method, headers=readonly_token())
            assert response.status_code == 405, (method, path)
