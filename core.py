"""cf-access-sso: turn a Cloudflare Access identity into a Hermes dashboard session.

Why this exists
---------------
Hermes refuses to serve a public hostname without a dashboard auth provider (the
June 2026 "hermes-0day" hardening: ``--insecure`` is a documented no-op, and a
loopback bind that would disable the gate then rejects the tunnel's
``Host: hermes.example.com`` unless ``dashboard.public_url`` declares it, which
re-engages the gate). The dashboard therefore always wants a credential.

A dashboard published through a Cloudflare Tunnel usually already has an
identity provider in front of it: Cloudflare Access (Google, GitHub, OTP, any
IdP Access supports). Once Access admits a browser, every request it
forwards to the origin carries ``Cf-Access-Jwt-Assertion``, an RS256 JWT signed
by the Access team's own keys. Asking for a *second* password behind that is
pure friction, and it is the friction this plugin removes.

How it works
------------
Two pieces, both additive:

* ``CfAccessBridgeMiddleware``: an ASGI layer installed OUTSIDE the auth gate.
  When ``mode: enforce`` and the request carries an Access assertion that
  verifies (signature against the team JWKS, pinned ``iss``, pinned ``aud`` when
  configured, expiry, and an email on ``allowed_emails``), it appends that
  assertion to the request's ``Cookie`` header as ``hermes_session_at``, the
  cookie the gate already knows how to read, under every name variant the gate
  may look for (``__Host-``, ``__Secure-``, bare: over HTTPS Hermes reads only the
  prefixed name its own setter would write). Nothing is ever blocked here: a
  request without a valid assertion is passed through untouched, so the normal
  gate (and the password fallback) still runs.
* ``CfAccessProvider``: the ``DashboardAuthProvider`` that the gate then calls
  ``verify_session()`` on. It re-verifies the same assertion independently, so
  the middleware is never the only thing standing between the internet and the
  dashboard, and a bug in the middleware cannot mint a session on its own.

The session is stateless: the assertion *is* the session token, so its lifetime
is exactly the Access app's session duration and signing out of Access ends it.
No secret is stored, nothing rotates, nothing to revoke.

Fail-closed defaults
--------------------
``mode`` defaults to ``observe``: verify and log, inject nothing. ``audience``
empty means "any aud this team signed" (observe only; enforce refuses to start
without it pinned), and ``allowed_emails`` empty means "nobody" in enforce mode
unless ``allow_any_email: true`` is set deliberately.

Files: this module holds everything; ``__init__.py`` (provider registration for
the plugin manager) and ``dashboard/api.py`` (the web server's import, which
installs the middleware) both load it by path.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Callable, Optional

log = logging.getLogger("cf-access-sso")

PROVIDER_NAME = "cfaccess"
PLUGIN_NAME = "cf-access-sso"

#: Cookie the gate reads (``hermes_cli/dashboard_auth/cookies.py``). Over plain
#: HTTP the reader tries ``__Host-``/``__Secure-``/bare. Over HTTPS (Hermes after
#: v0.22.5, i.e. behind any TLS-terminating proxy) it reads ONLY the name its own
#: setter writes: ``__Host-``, or ``__Secure-`` behind an ``X-Forwarded-Prefix``.
#: The bridge therefore offers every variant; whichever one the gate reads holds
#: the same verified assertion.
AT_COOKIE = "hermes_session_at"
PROVIDER_COOKIE = "hermes_session_provider"
_COOKIE_PREFIXES = ("__Host-", "__Secure-", "")

ASSERTION_HEADER = b"cf-access-jwt-assertion"
COOKIE_HEADER = b"cookie"

_ALGORITHMS = ["RS256"]
_LEEWAY_SECONDS = 60.0
_JWKS_REFRESH_SECONDS = 300

_DEFAULTS: dict[str, Any] = {
    # observe = verify + log, never inject. enforce = inject verified assertions.
    "mode": "observe",
    # Access team domain, e.g. "myteam.cloudflareaccess.com" (bare "myteam" is expanded).
    "team_domain": "",
    # Accepted `aud` values (the Access app's Client ID / aud claim). Empty = any,
    # which enforce refuses: pin the aud from an observe-mode log line first.
    "audience": [],
    # Who may hold a session. Empty = nobody in enforce mode (see allow_any_email).
    "allowed_emails": [],
    # Explicit opt-out of the email allowlist. Only sensible when the Access
    # policy itself is the intended boundary.
    "allow_any_email": False,
    # TEMPORARY DEBUG ONLY: log the full assertion so it can be replayed with
    # curl to prove the enforce path. Turn off when the check is done: the
    # assertion is a live credential for the Access session's lifetime.
    "capture_raw_header": False,
    "log_file": "",
}

_CFG: dict[str, Any] = dict(_DEFAULTS)
_LOCK = threading.Lock()
_JWKS_CLIENT: Any = None
_JWKS_URL: str = ""

# Diagnostics for /api/plugins/cf-access-sso/status and the log.
_SEEN: dict[str, Any] = {"last_event": None, "verified": 0, "rejected": 0, "injected": 0}


# --------------------------------------------------------------------------- config


def hermes_home() -> Path:
    """The active Hermes home, profile-aware.

    ``hermes_constants.get_hermes_home()`` honours a bound profile directory
    before ``HERMES_HOME``, so the log lands in the profile that is actually
    serving the dashboard. A plain ``os.environ`` read would miss that.
    """
    from hermes_constants import get_hermes_home

    return Path(get_hermes_home())


def log_file() -> Path:
    configured = str(_CFG.get("log_file") or "").strip()
    if configured:
        return Path(configured).expanduser()
    return hermes_home() / "logs" / "cf-access-sso.log"


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def configure(raw: dict[str, Any]) -> dict[str, Any]:
    """Merge plugin config into the live settings and validate what enforce needs.

    Returns the resolved config. A config that cannot enforce downgrades to
    ``observe`` with a warning rather than leaving the dashboard unreachable.
    """
    global _JWKS_CLIENT, _JWKS_URL

    merged = dict(_CFG)
    for key, value in (raw or {}).items():
        if key in _DEFAULTS:
            merged[key] = value

    team = str(merged.get("team_domain") or "").strip().lower().rstrip("/")
    if team and not team.endswith("cloudflareaccess.com"):
        team = f"{team}.cloudflareaccess.com"
    merged["team_domain"] = team
    merged["audience"] = _as_list(merged.get("audience"))
    merged["allowed_emails"] = [e.lower() for e in _as_list(merged.get("allowed_emails"))]
    merged["mode"] = str(merged.get("mode") or "observe").strip().lower()
    if merged["mode"] not in ("off", "observe", "enforce"):
        merged["mode"] = "observe"

    if merged["mode"] == "enforce":
        if not team:
            log.warning("cf-access-sso: enforce needs dashboard plugin config team_domain; downgrading to observe")
            merged["mode"] = "observe"
        elif not merged["audience"]:
            log.warning("cf-access-sso: enforce needs audience (pin the aud from an observe log line); downgrading to observe")
            merged["mode"] = "observe"
        elif not merged["allowed_emails"] and not merged["allow_any_email"]:
            log.warning("cf-access-sso: enforce needs allowed_emails (or allow_any_email: true); downgrading to observe")
            merged["mode"] = "observe"

    with _LOCK:
        _CFG.clear()
        _CFG.update(merged)
        if team != _JWKS_URL:
            _JWKS_CLIENT = None

    log.info("cf-access-sso configured: mode=%s team=%s aud=%s emails=%s",
             merged["mode"], team or "<unset>", merged["audience"] or "<any>",
             merged["allowed_emails"] or ("<any>" if merged["allow_any_email"] else "<none>"))
    return dict(merged)


def config() -> dict[str, Any]:
    with _LOCK:
        return dict(_CFG)


def read_plugin_settings() -> dict[str, Any]:
    """This plugin's ``plugins.entries.cf-access-sso.settings`` subtree.

    Read directly (not through a plugin ``ctx``) so ``dashboard/api.py``, which
    the web server imports without a ctx, resolves exactly the same settings the
    plugin manager sees, whichever of the two imports first. This is the read
    path the plugin guide documents for a plugin's own backend code:
    ``load_config_readonly()`` and ``plugins.entries.<id>.settings``. The
    returned config is shared, so it is only read here, never mutated.
    """
    try:
        from hermes_cli.config import load_config_readonly

        root = load_config_readonly() or {}
        plugins = root.get("plugins") if isinstance(root, Mapping) else None
        entries = plugins.get("entries") if isinstance(plugins, Mapping) else None
        entry = entries.get(PLUGIN_NAME) if isinstance(entries, Mapping) else None
        if not isinstance(entry, Mapping):
            return {}
        for subtree in ("settings", "config"):
            value = entry.get(subtree)
            if isinstance(value, Mapping) and value:
                return dict(value)
    except Exception as exc:
        log.debug("cf-access-sso: could not read plugin settings: %s", exc)
    return {}


def apply_settings() -> dict[str, Any]:
    """Configure from config.yaml. Safe to call from both entry points."""
    return configure(read_plugin_settings())


# --------------------------------------------------------------------------- logging


def _record(event: str, **fields: Any) -> None:
    """One JSONL line per interesting event, plus a throttled logger line.

    The assertion itself is never written unless ``capture_raw_header`` is on
    (debug only). It is a bearer credential for the Access session's lifetime.
    """
    payload = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event}
    payload.update({k: v for k, v in fields.items() if v not in (None, "", [], {})})
    with _LOCK:
        _SEEN["last_event"] = payload
    try:
        path = log_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, sort_keys=True) + "\n")
    except OSError as exc:
        log.debug("cf-access-sso: cannot write %s: %s", log_file(), exc)
    if event == "reject":
        log.info("cf-access-sso rejected request: %s", payload.get("reason"))


# --------------------------------------------------------------------------- verification


def _jwks_client() -> Any:
    """PyJWKClient for the Access team's cert endpoint, built once and cached.

    ``cache_keys=True`` + a 300 s lifespan matches the bundled providers, so a
    key rotation is picked up without a restart and a steady stream of requests
    costs one fetch per kid per 5 minutes.
    """
    global _JWKS_CLIENT, _JWKS_URL

    team = config()["team_domain"]
    if not team:
        raise RuntimeError("cf-access-sso: team_domain is not configured")
    url = f"https://{team}/cdn-cgi/access/certs"
    with _LOCK:
        if _JWKS_CLIENT is None or _JWKS_URL != url:
            from jwt import PyJWKClient

            _JWKS_CLIENT = PyJWKClient(
                url, cache_keys=True, lifespan=_JWKS_REFRESH_SECONDS,
                headers={"Accept": "application/json", "User-Agent": "HermesAgent/1.0"})
            _JWKS_URL = url
        return _JWKS_CLIENT


class VerificationError(Exception):
    """Why an assertion was not accepted. ``transport`` marks a JWKS outage."""

    def __init__(self, reason: str, *, transport: bool = False) -> None:
        super().__init__(reason)
        self.reason = reason
        self.transport = transport


#: PyJWT's message when the JWKS was fetched fine but holds no key for the
#: token's ``kid`` (PyJWKClient.get_signing_key raises a bare PyJWKClientError).
_KID_MISS = "Unable to find a signing key that matches"


def _is_transport_failure(exc: BaseException) -> bool:
    """True only when the team's key endpoint could not be used at all.

    Everything else is "not my token": a bearer that is not a JWT (DecodeError),
    an empty key set (PyJWKSetError), or a well-formed JWT whose ``kid`` the team
    never issued. Those must make ``verify_session`` return None (HTTP 401), not
    raise ProviderError (HTTP 503 "provider unreachable"). Same classification
    as hermes-agent's ``classify_jwks_lookup_error`` after issue #136773.
    """
    import jwt

    if isinstance(exc, jwt.PyJWKClientConnectionError):
        return True
    if isinstance(exc, (jwt.DecodeError, jwt.PyJWKSetError)):
        return False
    if isinstance(exc, jwt.PyJWKClientError):
        return not str(exc).startswith(_KID_MISS)  # a kid miss is foreign; anything else is a bad JWKS
    if isinstance(exc, jwt.InvalidTokenError):
        return False
    name = type(exc).__name__
    return "Connection" in name or "Timeout" in name


def verify_assertion(token: str, *, require_audience: bool = True) -> dict[str, Any]:
    """Verified claims of a Cloudflare Access assertion.

    Checks, in order: RS256 signature against the team JWKS (kid-matched),
    ``iss`` == the team origin, time claims with 60 s of leeway, ``aud`` against
    the pinned list when one is configured, and the email allowlist. Raises
    :class:`VerificationError`; ``transport=True`` means "could not reach the
    JWKS", which callers must not treat as "not authenticated" forever.
    """
    import jwt

    cfg = config()
    if not token or not isinstance(token, str):
        raise VerificationError("empty assertion")

    try:
        client = _jwks_client()
    except Exception as exc:  # pragma: no cover - config guard
        raise VerificationError(f"jwks unavailable: {exc}", transport=True) from exc

    try:
        signing_key = client.get_signing_key_from_jwt(token)
    except Exception as exc:
        raise VerificationError(f"jwks lookup failed: {type(exc).__name__}: {exc}",
                                transport=_is_transport_failure(exc)) from exc

    options: dict[str, Any] = {"require": ["exp", "iat", "iss", "sub"]}
    audience = cfg["audience"]
    verify_aud = bool(audience) and require_audience
    options["verify_aud"] = verify_aud
    try:
        claims = jwt.decode(
            token, signing_key.key, algorithms=_ALGORITHMS,
            issuer=f"https://{cfg['team_domain']}",
            audience=(audience[0] if verify_aud and len(audience) == 1 else audience),
            leeway=_LEEWAY_SECONDS, options=options)
    except jwt.PyJWTError as exc:
        raise VerificationError(f"{type(exc).__name__}: {exc}") from exc

    # Cloudflare stamps app assertions with type="app" (org-level tokens use
    # type="org"). Only the per-app assertion is valid for this origin.
    if str(claims.get("type") or "app").lower() != "app":
        raise VerificationError(f"unexpected type claim {claims.get('type')!r}")

    token_auds = claims.get("aud")
    token_auds = _as_list(token_auds)
    if audience and token_auds and not set(token_auds) & set(audience):
        raise VerificationError(f"aud {token_auds} not in pinned {audience}")

    email = str(claims.get("email") or "").strip().lower()
    if not email:
        # Service tokens and non-identity assertions carry no email: never a person.
        raise VerificationError("assertion has no email claim")
    if not cfg["allow_any_email"]:
        if not cfg["allowed_emails"]:
            raise VerificationError("allowed_emails is empty")
        if email not in cfg["allowed_emails"]:
            raise VerificationError(f"email {email} not in allowed_emails")

    return claims


def session_from_claims(claims: dict[str, Any], token: str):
    from hermes_cli.dashboard_auth import Session

    email = str(claims.get("email") or "").strip().lower()
    return Session(
        user_id=str(claims.get("sub") or email),
        email=email,
        display_name=str(claims.get("preferred_username") or claims.get("name") or email),
        org_id="",
        provider=PROVIDER_NAME,
        expires_at=int(claims.get("exp") or 0),
        access_token=token,
        refresh_token="",
        issuer=str(claims.get("iss") or ""),
    )


# --------------------------------------------------------------------------- provider


def build_provider():
    from hermes_cli.dashboard_auth import (
        DashboardAuthProvider, InvalidCodeError, ProviderError, RefreshExpiredError)

    class CfAccessProvider(DashboardAuthProvider):
        """Sessions whose access token IS the Cloudflare Access assertion.

        No interactive leg: Access already ran the browser through Google before
        the request reached us. ``verify_session`` is the real check. The
        middleware only ever *offers* a token, it never vouches for one.
        """

        name = PROVIDER_NAME
        display_name = "Cloudflare Access"
        supports_session = True
        supports_password = False
        supports_token = False

        def start_login(self, *, redirect_uri: str):
            # The "Sign in with Cloudflare Access" button. There is no IdP round
            # trip to start: Access already authenticated this browser, and the
            # bridge turns that into a session on the very next request. So the
            # "login" is just a redirect back into the app.
            from hermes_cli.dashboard_auth import LoginStart

            if config()["mode"] != "enforce":
                raise ProviderError(
                    "Cloudflare Access sign-in is not enabled yet (cf-access-sso is in "
                    f"{config()['mode']!r} mode). Use the username/password form for now.")
            return LoginStart(redirect_url="/", cookie_payload={})

        def complete_login(self, *, code: str, state: str, code_verifier: str, redirect_uri: str):
            raise InvalidCodeError("cf-access-sso has no interactive callback")

        def verify_session(self, *, access_token: str):
            try:
                claims = verify_assertion(access_token)
            except VerificationError as exc:
                if exc.transport:
                    raise ProviderError(str(exc)) from exc
                return None
            return session_from_claims(claims, access_token)

        def refresh_session(self, *, refresh_token: str):
            # No refresh token is ever issued: the assertion expires with the
            # Access session and the next request carries a fresh one.
            raise RefreshExpiredError("cf-access-sso sessions do not rotate")

        def revoke_session(self, *, refresh_token: str) -> None:
            return None

    return CfAccessProvider()


# --------------------------------------------------------------------------- middleware


def _header(scope: dict, name: bytes) -> Optional[bytes]:
    for key, value in scope.get("headers") or ():
        if key == name:
            return value
    return None


_UNKNOWN = object()


def _gate_access_cookie(scope: dict) -> Any:
    """The access-token cookie the gate itself would read from *scope*.

    Uses Hermes's own reader so the bridge and the gate can't disagree about
    cookie names again (they did once: Hermes stopped reading bare names over
    HTTPS). Returns the value, ``None`` when the gate would see no session, or
    ``_UNKNOWN`` when the reader isn't importable or fails.
    """
    try:
        from hermes_cli.dashboard_auth.cookies import read_session_cookies
        from starlette.requests import Request

        # Request() only takes http scopes; a websocket scope reads the same.
        return read_session_cookies(Request(dict(scope, type="http")))[0]
    except Exception:
        return _UNKNOWN


def _has_session_cookie(scope: dict, cookie_header: str) -> bool:
    """True when the browser already presents a session cookie the gate will read.

    A cookie the gate ignores (a bare name over HTTPS, a planted ``__Secure-``
    one) doesn't count, or it would block the bridge and loop the browser on
    ``/login``.
    """
    at = _gate_access_cookie(scope)
    if at is not _UNKNOWN:
        return at is not None
    lowered = cookie_header.lower()
    return any(f"{prefix}{AT_COOKIE}=".lower() in lowered for prefix in _COOKIE_PREFIXES)


def bridge_scope(scope: dict) -> str:
    """Offer a verified Access assertion to the gate. Returns an outcome token.

    Appends (never replaces) the ``Cookie`` header so the browser's own cookies
    survive, and never raises: any failure means "pass the request through
    exactly as it arrived", which leaves the password fallback fully in charge.
    """
    cfg = config()
    mode = cfg["mode"]
    if mode == "off":
        return "off"

    assertion = _header(scope, ASSERTION_HEADER)
    cookie_header = (_header(scope, COOKIE_HEADER) or b"").decode("latin-1")
    headers_seen = [key.decode("latin-1") for key, _ in scope.get("headers") or ()
                    if key.decode("latin-1").startswith("cf-access")]

    if assertion is None:
        if mode == "observe":
            _record("observe", result="no_assertion", path=scope.get("path", ""),
                    cf_headers=headers_seen, note="Access forwarded no assertion")
        return "no_assertion"

    token = assertion.decode("latin-1").strip()
    try:
        claims = verify_assertion(token, require_audience=(mode == "enforce"))
    except VerificationError as exc:
        with _LOCK:
            _SEEN["rejected"] += 1
        _record("reject", reason=exc.reason, transport=exc.transport or None,
                path=scope.get("path", ""), cf_headers=headers_seen,
                assertion=token if cfg["capture_raw_header"] else None,
                unverified=_unsafe_claims(token))
        return "rejected"

    email = str(claims.get("email") or "")
    auds = _as_list(claims.get("aud"))
    with _LOCK:
        _SEEN["verified"] += 1

    if mode != "enforce":
        _record("observe", result="verified", path=scope.get("path", ""), email=email,
                aud=auds, iss=claims.get("iss"), exp=claims.get("exp"),
                sub=claims.get("sub"), cf_headers=headers_seen,
                assertion=token if cfg["capture_raw_header"] else None)
        return "verified_not_injected"

    if _has_session_cookie(scope, cookie_header):
        # A real Hermes session (e.g. the password fallback) is already in play.
        return "already_authenticated"

    offered = "; ".join(f"{prefix}{AT_COOKIE}={token}; {prefix}{PROVIDER_COOKIE}={PROVIDER_NAME}"
                        for prefix in _COOKIE_PREFIXES)
    injected = f"{cookie_header}; {offered}" if cookie_header else offered
    pairs = list(scope.get("headers") or ())
    replaced = False
    for index, (key, _value) in enumerate(pairs):
        if key == COOKIE_HEADER:
            pairs[index] = (key, injected.encode("latin-1"))
            replaced = True
            break
    if not replaced:
        pairs.append((COOKIE_HEADER, injected.encode("latin-1")))
    scope["headers"] = pairs

    # Prove the gate will actually read what was offered. If a future Hermes
    # renames its session cookie, say so in the log instead of looping on /login.
    seen_by_gate = _gate_access_cookie(scope)
    if seen_by_gate is not _UNKNOWN and seen_by_gate != token:
        with _LOCK:
            _SEEN["unread"] = _SEEN.get("unread", 0) + 1
        _record("inject_unread", path=scope.get("path", ""), email=email,
                scheme=scope.get("scheme"),
                note="the gate does not read the injected cookie; Hermes changed its "
                     "session cookie names, so Access SSO cannot log in")
        return "injected_unread"

    with _LOCK:
        _SEEN["injected"] += 1
    _record("inject", path=scope.get("path", ""), email=email, aud=auds,
            method=(scope.get("method") or "").upper() or None,
            assertion=token if cfg["capture_raw_header"] else None)
    return "injected"


def _unsafe_claims(token: str) -> dict[str, Any]:
    """Unverified claims, for a rejection line only. Never trusted, never used
    to decide anything. Makes a config-drift rejection readable in one log line."""
    try:
        import jwt

        claims = jwt.decode(token, options={"verify_signature": False, "verify_exp": False})
        return {"iss": claims.get("iss"), "aud": _as_list(claims.get("aud")),
                "email": claims.get("email"), "exp": claims.get("exp")}
    except Exception:
        return {}


def install_middleware(app: Any) -> bool:
    """Put the bridge OUTSIDE the already-registered gate. True when installed.

    Called from ``dashboard/api.py`` while the web server module is still
    importing (``app`` exists, the middleware stack is not built yet). A hot
    mount after startup cannot add middleware (Starlette refuses once the app
    has started), so that path logs and gives up rather than half-installing.
    """
    if app is None:
        return False
    for existing in getattr(app, "user_middleware", []) or []:
        if getattr(existing, "cls", None).__name__ == "CfAccessBridgeMiddleware":
            return True
    try:
        app.add_middleware(CfAccessBridgeMiddleware)
    except Exception as exc:
        log.warning("cf-access-sso: could not install middleware (%s); the dashboard "
                    "keeps its existing auth and no Access SSO is active", exc)
        return False
    log.info("cf-access-sso: bridge middleware installed (mode=%s)", config()["mode"])
    return True


class CfAccessBridgeMiddleware:
    """Pure ASGI bridge: Access assertion in, session cookie offered, never blocked."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") in ("http", "websocket"):
            try:
                bridge_scope(scope)
            except Exception as exc:  # never let the bridge break a request
                log.warning("cf-access-sso: bridge error, passing request through: %s", exc)
        await self.app(scope, receive, send)


def status() -> dict[str, Any]:
    with _LOCK:
        return {"config": dict(_CFG), "seen": dict(_SEEN), "log_file": str(log_file())}
