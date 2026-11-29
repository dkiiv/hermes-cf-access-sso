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
``CfAccessProvider`` is a ``DashboardAuthProvider`` with
``supports_request_auth = True``. The dashboard's auth gate calls its
``verify_request_auth(request)`` for a protected request that has no valid
session cookie. The provider reads ``Cf-Access-Jwt-Assertion`` and verifies it:
RS256 signature against the team's keys, pinned ``iss`` and ``aud``,
``exp``/``iat``, ``type == app``, and an email on ``allowed_emails``. A request
that passes gets a ``Session``; anything else gets ``None`` and the gate carries
on to its normal login (the bundled password provider stays registered). Only a
key endpoint the provider cannot reach raises ``ProviderError`` (HTTP 503).

Session lifetime: there is none to manage. The gate verifies the assertion on
every request, sets no cookie and never refreshes. ``expires_at`` is the
assertion's ``exp``. Only the team's public keys are cached (5 minutes). So an
Access logout or a policy change takes effect on the next request.

No middleware, no cookie rewriting, no import of ``hermes_cli.web_server``.
That needs the request-auth seam (hermes-agent PR #93180). On a Hermes without
it, the provider registers but the gate never asks it anything, so the
dashboard keeps its password login and logs a warning.

Fail-closed defaults
--------------------
``mode`` defaults to ``observe``: verify and log, admit nobody. ``audience``
empty means "any aud this team signed" (observe only; enforce refuses to start
without it pinned), and ``allowed_emails`` empty means "nobody" in enforce mode
unless ``allow_any_email: true`` is set deliberately.

Files: this module holds everything. ``__init__.py`` registers the provider;
``dashboard/api.py`` serves a gated diagnostic ``/status`` route.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger("cf-access-sso")

PROVIDER_NAME = "cfaccess"
PLUGIN_NAME = "cf-access-sso"

#: The header Cloudflare Access adds to every request it forwards to the origin.
ASSERTION_HEADER = "cf-access-jwt-assertion"

_ALGORITHMS = ["RS256"]
_LEEWAY_SECONDS = 60.0
_JWKS_REFRESH_SECONDS = 300

_DEFAULTS: dict[str, Any] = {
    # observe = verify + log, admit nobody. enforce = verified assertions become sessions.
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
_SEEN: dict[str, Any] = {"last_event": None, "verified": 0, "rejected": 0, "accepted": 0, "outages": 0}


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


def session_from_claims(claims: dict[str, Any]):
    """A request-scoped Session for a verified assertion.

    ``access_token`` and ``refresh_token`` stay empty: the session lives only on
    ``request.state`` for one request, the gate sets no cookie for it, and nothing
    downstream needs the assertion itself. ``expires_at`` is the assertion's exp.
    """
    from hermes_cli.dashboard_auth import Session

    email = str(claims.get("email") or "").strip().lower()
    return Session(
        user_id=str(claims.get("sub") or email),
        email=email,
        display_name=str(claims.get("preferred_username") or claims.get("name") or email),
        org_id="",
        provider=PROVIDER_NAME,
        expires_at=int(claims.get("exp") or 0),
        access_token="",
        refresh_token="",
        issuer=str(claims.get("iss") or ""),
    )


# --------------------------------------------------------------------------- request auth


def _request_header(request: Any, name: str) -> str:
    headers = getattr(request, "headers", None)
    if headers is None:
        return ""
    value = headers.get(name)
    return str(value).strip() if value else ""


def _request_path(request: Any) -> str:
    url = getattr(request, "url", None)
    return str(getattr(url, "path", "") or "")


#: Assertions already logged as accepted, so a browser's every request does not
#: append a line. Bounded; keyed by the token's last 32 chars (part of the
#: signature, unique per assertion, useless on its own).
_ACCEPT_LOGGED: "dict[str, int]" = {}
_ACCEPT_LOGGED_MAX = 256


def _log_accept_once(token: str, claims: dict[str, Any], request: Any) -> None:
    key = token[-32:]
    with _LOCK:
        if key in _ACCEPT_LOGGED:
            return
        if len(_ACCEPT_LOGGED) >= _ACCEPT_LOGGED_MAX:
            _ACCEPT_LOGGED.clear()
        _ACCEPT_LOGGED[key] = int(claims.get("exp") or 0)
    _record("accept", path=_request_path(request), email=claims.get("email"),
            aud=_as_list(claims.get("aud")), exp=claims.get("exp"),
            assertion=token if config()["capture_raw_header"] else None)


def request_session(request: Any):
    """The gate's question: does this request carry a valid Access identity?

    Returns a Session (enforce mode, assertion verified), or None (no header,
    rejected, or observe mode). Raises ``ProviderError`` only when the team's key
    endpoint cannot be reached, because then the provider can neither confirm nor
    deny, and the gate answers 503 instead of a misleading 401.
    """
    cfg = config()
    mode = cfg["mode"]
    if mode == "off":
        return None
    token = _request_header(request, ASSERTION_HEADER)
    if not token:
        if mode == "observe":
            _record("observe", result="no_assertion", path=_request_path(request))
        return None
    try:
        claims = verify_assertion(token, require_audience=(mode == "enforce"))
    except VerificationError as exc:
        with _LOCK:
            _SEEN["outages" if exc.transport else "rejected"] += 1
        _record("outage" if exc.transport else "reject", reason=exc.reason,
                path=_request_path(request),
                assertion=token if cfg["capture_raw_header"] else None,
                unverified=_unsafe_claims(token))
        if exc.transport and mode == "enforce":
            from hermes_cli.dashboard_auth import ProviderError

            raise ProviderError(f"Cloudflare Access keys unreachable: {exc.reason}") from exc
        return None
    with _LOCK:
        _SEEN["verified"] += 1
    if mode != "enforce":
        _record("observe", result="verified", path=_request_path(request), email=claims.get("email"),
                aud=_as_list(claims.get("aud")), iss=claims.get("iss"), exp=claims.get("exp"),
                assertion=token if cfg["capture_raw_header"] else None)
        return None
    with _LOCK:
        _SEEN["accepted"] += 1
    _log_accept_once(token, claims, request)
    return session_from_claims(claims)


def has_request_auth_seam() -> bool:
    """True when this Hermes's gate consults ``verify_request_auth`` (PR #93180)."""
    try:
        from hermes_cli.dashboard_auth import DashboardAuthProvider
    except Exception:
        return False
    return hasattr(DashboardAuthProvider, "verify_request_auth")


# --------------------------------------------------------------------------- provider


def build_provider():
    from hermes_cli.dashboard_auth import (
        DashboardAuthProvider, InvalidCodeError, ProviderError, RefreshExpiredError)

    class CfAccessProvider(DashboardAuthProvider):
        """Request-scoped sessions from the Cloudflare Access assertion.

        Not a cookie-session provider (``supports_session = False``): it is never
        offered on the login page and never asked to verify a cookie. Access
        already ran the browser through its IdP before the request arrived, so
        there is no Hermes-side login flow to start.
        """

        name = PROVIDER_NAME
        display_name = "Cloudflare Access"
        supports_session = False
        supports_password = False
        supports_token = False
        supports_request_auth = True
        interactive_login = False

        def verify_request_auth(self, *, request):
            return request_session(request)

        def start_login(self, *, redirect_uri: str):
            raise ProviderError("Cloudflare Access has no Hermes-side sign-in: open the dashboard "
                                "through its Access URL.")

        def complete_login(self, *, code: str, state: str, code_verifier: str, redirect_uri: str):
            raise InvalidCodeError("cf-access-sso has no interactive callback")

        def verify_session(self, *, access_token: str):
            return None  # no cookie sessions in this scheme

        def refresh_session(self, *, refresh_token: str):
            raise RefreshExpiredError("cf-access-sso sessions do not refresh")

        def revoke_session(self, *, refresh_token: str) -> None:
            return None

    return CfAccessProvider()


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


def status() -> dict[str, Any]:
    with _LOCK:
        return {"config": dict(_CFG), "seen": dict(_SEEN), "log_file": str(log_file()),
                "request_auth_seam": has_request_auth_seam()}
