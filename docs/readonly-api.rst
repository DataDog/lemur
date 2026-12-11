Read-only metadata API
======================

The optional ``/api/1/readonly`` API accepts short-lived JWTs from explicitly
configured issuers. It is disabled by default. Enable it only on the intended
instance, with all of the following settings:

.. code-block:: python

    READ_ONLY_API_ENABLED = True
    READ_ONLY_API_AUDIENCE = "your-namespace"
    READ_ONLY_API_ISSUERS = ["https://your-issuer.example/identity"]
    READ_ONLY_API_ENVIRONMENT = "test"
    READ_ONLY_API_ACCOUNT = "readonly-service"
    READ_ONLY_API_ALLOWED_HOSTS = ["lemur.example.com"]

Every check fails closed. While ``READ_ONLY_API_ENABLED`` is false, every path
under the API returns 404. When it is enabled and any other setting is missing
or empty, requests return 503.

``READ_ONLY_API_ALLOWED_HOSTS`` is a list of host names that may serve the API.
The request host is compared case-insensitively without its port, and GET
requests for any other host return 404. A missing or empty list (or a plain
string) returns 503.

Tokens must have a verified signature, matching issuer and audience, unexpired
``exp``, nonempty ``sub`` and ``email``, and an ``environment`` claim matching the
configuration. The email must identify an existing active Lemur user, otherwise
the request returns 403. That user only gates access: requests never run with
the caller's own roles.

Instead, every request acts as the account named by ``READ_ONLY_API_ACCOUNT``.
That account is loaded on every request and must exist, be active, and hold
exactly the ``read-only`` role and nothing else. Any other role (for example
``admin``, ``operator`` or a per-user role) makes requests return 503 until the
account is fixed. The caller's email and the acting account's username are
logged at info level for each request; tokens are never logged.
``readonly/session`` returns the caller's ``email``, the acting account as
``actingAs``, and ``readOnly: true``.

This API does not create users, change roles, exchange credentials, or issue
Lemur tokens. Its credentials are not accepted by the normal Lemur management
API, which only accepts locally issued HS256 tokens.

The only supported operations are GET requests to ``readonly/session``,
``readonly/certificates`` and ``readonly/certificates/<numeric-id>``. The list
accepts ``page``, ``count`` (up to 100), and a common-name ``query``. Responses
project an explicit set of metadata, excluding private keys, PEM material,
certificate requests, destination options and source configuration. Responses
are sent with ``Cache-Control: no-store``.

Every route in the API is registered for GET only, and all other methods
return 405 before authentication, regardless of the authenticated user's
roles. Each request uses a separate PostgreSQL connection in a
``SET TRANSACTION READ ONLY`` transaction as an additional enforcement boundary,
so even an accidental write is rejected by the database. Other database engines
are not supported by this API.
