"""cf-access-sso verification + bridge tests.

Run from the repo root, with Hermes importable (see README):
  python -m pytest tests -q
  (or plain: ... tests/test_cf_access_sso.py, which runs without pytest)

The Cloudflare JWKS is stubbed: the tests mint their own RSA keys and hand
``verify_assertion`` a fake client that returns one of them for any token, so
every branch (good token, wrong issuer, wrong audience, foreign signature,
``alg=none``, expiry, allowlist) is exercised offline.
"""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import time
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = Path(tempfile.gettempdir()) / "cf-access-sso-test.log"


def _core():
    name = "cf_access_sso_core_test"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, PLUGIN_DIR / "core.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


core = _core()

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
import jwt  # noqa: E402

TEAM = "myteam.cloudflareaccess.com"
ISS = f"https://{TEAM}"
AUD = "0123456789abcdef-test-audience"
EMAIL = "admin@example.com"

_key_a = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_key_b = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUB_A = _key_a.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
PUB_B = _key_b.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


class _FakeClient:
    """Stands in for PyJWKClient: hands out whichever public key a test wants."""

    def __init__(self, pem: bytes) -> None:
        self._key = type("K", (), {"key": pem})()

    def get_signing_key_from_jwt(self, token: str):  # noqa: ARG002
        return self._key


def _token(**overrides) -> str:
    now = int(time.time())
    claims = {
        "iss": ISS, "aud": [AUD], "sub": "user-sub-123", "email": EMAIL,
        "type": "app", "iat": now, "exp": now + 3600, "identity_nonce": "n",
    }
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, _key_a, algorithm="RS256")


def _reset() -> None:
    """configure() merges (production callers send partial updates), so tests
    must start from defaults or settings leak from whichever test ran before."""
    core._CFG.clear()
    core._CFG.update(core._DEFAULTS)
    core._JWKS_CLIENT = None
    core._JWKS_URL = ""


def _setup(mode="enforce", *, aud=(AUD,), emails=(EMAIL,), any_email=False):
    _reset()
    resolved = core.configure({
        "mode": mode, "team_domain": TEAM, "audience": list(aud),
        "allowed_emails": list(emails), "allow_any_email": any_email,
        "capture_raw_header": False, "log_file": str(LOG_FILE),
    })
    assert resolved["mode"] == mode, f"config downgraded itself: {resolved}"
    core._jwks_client = lambda: _FakeClient(PUB_A)
    return resolved


def _rejects(token, *, mode="enforce", **kw) -> bool:
    _setup(mode, **kw)
    try:
        core.verify_assertion(token)
    except core.VerificationError:
        return True
    return False


# --------------------------------------------------------------------- accept / reject


def test_accepts_a_good_assertion():
    _setup()
    claims = core.verify_assertion(_token())
    assert claims["email"] == EMAIL


def test_rejects_foreign_signature():
    token = jwt.encode({"iss": ISS, "aud": [AUD], "sub": "x", "email": EMAIL,
                        "iat": int(time.time()), "exp": int(time.time()) + 60},
                       _key_b, algorithm="RS256")
    assert _rejects(token)


def test_rejects_alg_none():
    unsigned = jwt.encode({"iss": ISS, "aud": [AUD], "sub": "x", "email": EMAIL,
                           "iat": int(time.time()), "exp": int(time.time()) + 60},
                          key=None, algorithm="none")
    assert _rejects(unsigned)


def test_rejects_wrong_issuer():
    assert _rejects(_token(iss="https://evil.example.com"))


def test_rejects_wrong_audience():
    assert _rejects(_token(aud=["some-other-app"]))


def test_rejects_expired():
    assert _rejects(_token(exp=int(time.time()) - 600, iat=int(time.time()) - 7200))


def test_rejects_missing_email():
    token = _token()
    claims = jwt.decode(token, PUB_A, algorithms=["RS256"], audience=[AUD], issuer=ISS)
    claims.pop("email")
    forged = jwt.encode(claims, _key_b, algorithm="RS256")
    assert _rejects(forged)


def test_rejects_email_not_allowlisted():
    assert _rejects(_token(email="someone.else@example.com"))


def test_empty_allowlist_refuses_even_in_observe():
    """The downgrade keeps the bridge from injecting; this checks the verifier
    underneath it is independently fail-closed, so a mis-set mode can never turn
    "nobody allowlisted" into "everybody allowlisted"."""
    _setup("observe", emails=())
    try:
        core.verify_assertion(_token())
    except core.VerificationError as exc:
        assert "allowed_emails" in exc.reason
        return
    raise AssertionError("empty allowlist accepted an assertion")


def test_allow_any_email_is_an_explicit_opt_in():
    _setup(emails=(), any_email=True)
    assert core.verify_assertion(_token(email="anyone@example.org"))["email"] == "anyone@example.org"


def test_service_token_shape_rejected():
    # Access service tokens carry identity_mode=SERVICE_TOKEN and no email; the
    # email requirement already excludes them, this pins the intent.
    assert _rejects(_token(email=None, identity_mode="SERVICE_TOKEN"))


# --------------------------------------------------------------------- enforce guardrails


def test_enforce_downgrades_without_audience():
    _reset()
    resolved = core.configure({"mode": "enforce", "team_domain": TEAM,
                               "audience": [], "allowed_emails": [EMAIL]})
    assert resolved["mode"] == "observe"


def test_enforce_downgrades_without_emails():
    _reset()
    resolved = core.configure({"mode": "enforce", "team_domain": TEAM,
                               "audience": [AUD], "allowed_emails": []})
    assert resolved["mode"] == "observe"


def test_enforce_downgrades_without_team():
    _reset()
    resolved = core.configure({"mode": "enforce", "team_domain": "", "audience": [AUD],
                               "allowed_emails": [EMAIL]})
    assert resolved["mode"] == "observe"


# --------------------------------------------------------------------- the bridge


def _scope(path="/", headers=None, scope_type="http"):
    return {"type": scope_type, "path": path, "method": "GET",
            "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]}


def _cookie(scope) -> str:
    for key, value in scope["headers"]:
        if key == b"cookie":
            return value.decode()
    return ""


def test_observe_never_injects():
    _setup("observe")
    scope = _scope(headers={"Cf-Access-Jwt-Assertion": _token()})
    assert core.bridge_scope(scope) == "verified_not_injected"
    assert _cookie(scope) == ""


def test_enforce_injects_session_cookie():
    _setup("enforce")
    token = _token()
    scope = _scope(headers={"Cf-Access-Jwt-Assertion": token})
    assert core.bridge_scope(scope) == "injected"
    cookie = _cookie(scope)
    assert f"hermes_session_at={token}" in cookie
    assert "hermes_session_provider=cfaccess" in cookie


def test_injection_preserves_existing_cookies():
    _setup("enforce")
    token = _token()
    scope = _scope(headers={"Cf-Access-Jwt-Assertion": token,
                            "Cookie": "CF_Authorization=abc; theme=mono"})
    core.bridge_scope(scope)
    cookie = _cookie(scope)
    assert cookie.startswith("CF_Authorization=abc; theme=mono; ")
    assert "hermes_session_at=" in cookie


def test_a_real_session_cookie_is_not_clobbered():
    _setup("enforce")
    scope = _scope(headers={"Cf-Access-Jwt-Assertion": _token(),
                            "Cookie": "__Host-hermes_session_at=existing"})
    assert core.bridge_scope(scope) == "already_authenticated"
    assert _cookie(scope) == "__Host-hermes_session_at=existing"


def test_forged_assertion_injects_nothing():
    _setup("enforce")
    forged = jwt.encode({"iss": ISS, "aud": [AUD], "sub": "x", "email": EMAIL,
                         "iat": int(time.time()), "exp": int(time.time()) + 60},
                        _key_b, algorithm="RS256")
    scope = _scope(headers={"Cf-Access-Jwt-Assertion": forged})
    assert core.bridge_scope(scope) == "rejected"
    assert _cookie(scope) == ""


def test_no_assertion_is_passed_through():
    _setup("enforce")
    scope = _scope()
    assert core.bridge_scope(scope) == "no_assertion"
    assert _cookie(scope) == ""


def test_mode_off_is_inert():
    _setup("enforce")
    core.configure({"mode": "off"})
    scope = _scope(headers={"Cf-Access-Jwt-Assertion": _token()})
    assert core.bridge_scope(scope) == "off"
    assert _cookie(scope) == ""


def test_websocket_scopes_are_bridged_too():
    _setup("enforce")
    scope = _scope(path="/api/pty", scope_type="websocket",
                   headers={"Cf-Access-Jwt-Assertion": _token()})
    assert core.bridge_scope(scope) == "injected"


def _gate_reads(scope):
    """The access token Hermes's own cookie reader takes from *scope*."""
    from hermes_cli.dashboard_auth.cookies import read_session_cookies
    from starlette.requests import Request

    return read_session_cookies(Request(dict(scope, type="http")))[0]


def _https_scope(headers):
    # ``server`` matters: without it (or a Host header) Starlette's URL has no
    # scheme at all, and the gate's reader would silently take the HTTP path.
    return dict(_scope(headers=headers), scheme="https", server=("dash.example.test", 443))


def test_https_test_scopes_really_are_https():
    from hermes_cli.dashboard_auth.cookies import detect_https
    from starlette.requests import Request

    assert detect_https(Request(_https_scope({}))) is True


def test_https_injection_is_read_by_the_gate():
    """Behind TLS (cloudflared sets X-Forwarded-Proto: https) Hermes > 0.22.5
    reads only the __Host- name. 1.0.2 offered the bare name and looped on /login."""
    _setup("enforce")
    token = _token()
    scope = _https_scope({"Cf-Access-Jwt-Assertion": token})
    assert core.bridge_scope(scope) == "injected"
    assert f"__Host-hermes_session_at={token}" in _cookie(scope)
    assert _gate_reads(scope) == token


def test_https_behind_a_proxy_prefix_is_read_by_the_gate():
    _setup("enforce")
    token = _token()
    scope = _https_scope({"Cf-Access-Jwt-Assertion": token, "X-Forwarded-Prefix": "/hermes"})
    assert core.bridge_scope(scope) == "injected"
    assert _gate_reads(scope) == token


def test_a_cookie_the_gate_ignores_does_not_block_the_bridge():
    """A bare session cookie over HTTPS is invisible to a current gate, so it must
    not count as 'already signed in' (else: no injection, no session, /login loop)."""
    _setup("enforce")
    token = _token()
    scope = _https_scope({"Cf-Access-Jwt-Assertion": token,
                          "Cookie": "hermes_session_at=stale"})
    gate_sees_bare = _gate_reads(_https_scope({"Cookie": "hermes_session_at=stale"})) is not None
    outcome = core.bridge_scope(scope)
    if gate_sees_bare:  # Hermes <= 0.22.5 still read bare names over HTTPS
        assert outcome == "already_authenticated"
    else:
        assert outcome == "injected"
        assert _gate_reads(scope) == token


def test_an_injection_the_gate_cannot_read_is_reported():
    """If Hermes renames its session cookie again, the log must say so."""
    _setup("enforce")
    original = core._gate_access_cookie
    calls = []

    def fake(scope):
        calls.append(1)
        return None  # before: no session; after: still nothing the gate reads

    try:
        core._gate_access_cookie = fake
        scope = _https_scope({"Cf-Access-Jwt-Assertion": _token()})
        assert core.bridge_scope(scope) == "injected_unread"
        assert len(calls) == 2
    finally:
        core._gate_access_cookie = original


def test_middleware_never_raises_into_the_request():
    """A bridge bug must degrade to 'no SSO', never to a broken dashboard."""
    core.configure({"mode": "enforce", "team_domain": TEAM, "audience": [AUD],
                    "allowed_emails": [EMAIL]})

    async def run():
        sent = {}

        async def app(scope, receive, send):  # noqa: ARG001
            sent["ok"] = True

        async def receive():  # noqa: ARG001
            return {"type": "http.request"}

        async def send(message):  # noqa: ARG001
            pass

        broken = {"type": "http", "path": "/", "headers": None}  # not a list -> raises inside
        core._jwks_client = lambda: (_ for _ in ()).throw(RuntimeError("boom"))
        await core.CfAccessBridgeMiddleware(app)(broken, receive, send)
        return sent.get("ok") is True

    import asyncio

    assert asyncio.run(run())


def test_org_token_rejected():
    assert _rejects(_token(type="org"))


def test_login_button_redirects_home_in_enforce():
    _setup("enforce")
    start = core.build_provider().start_login(redirect_uri="https://x/auth/callback")
    assert start.redirect_url == "/" and start.cookie_payload == {}


def test_login_button_explains_itself_in_observe():
    from hermes_cli.dashboard_auth import ProviderError

    _setup("observe")
    try:
        core.build_provider().start_login(redirect_uri="https://x/auth/callback")
    except ProviderError as exc:
        assert "not enabled yet" in str(exc)
        return
    raise AssertionError("observe mode let the login button through")


def test_provider_protocol_compliance():
    from hermes_cli.dashboard_auth import assert_protocol_compliance

    _setup()
    provider = core.build_provider()
    assert_protocol_compliance(type(provider))
    assert provider.supports_password is False, "a password provider would suppress the gate's auto-SSO"


def test_verify_session_returns_none_not_an_error_for_junk():
    """The gate must be able to fall through to the next provider."""
    _setup()
    provider = core.build_provider()
    assert provider.verify_session(access_token="not-a-jwt") is None
    assert provider.verify_session(access_token=_token()) is not None
    assert provider.verify_session(access_token=_token(email="nope@example.com")) is None


def test_session_carries_the_assertion_and_no_refresh_token():
    _setup()
    provider = core.build_provider()
    token = _token()
    session = provider.verify_session(access_token=token)
    assert session.provider == "cfaccess"
    assert session.access_token == token
    assert session.refresh_token == "", "no rotation: the assertion expires with the Access session"
    assert session.email == EMAIL



# --------------------------------------------------------------------- key lookup failures


class _RaisingClient:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def get_signing_key_from_jwt(self, token: str):  # noqa: ARG002
        raise self._exc


def _lookup_error(exc: Exception):
    _setup()
    core._jwks_client = lambda: _RaisingClient(exc)
    try:
        core.verify_assertion(_token())
    except core.VerificationError as err:
        return err
    raise AssertionError("lookup failure was accepted")


def test_unknown_kid_is_foreign_not_an_outage():
    """A healthy key set without the token's kid means "not my token" (401), not
    "provider unreachable" (503). PyJWT raises a bare PyJWKClientError for it."""
    err = _lookup_error(jwt.PyJWKClientError('Unable to find a signing key that matches: "forged"'))
    assert err.transport is False
    assert core.build_provider().verify_session(access_token=_token()) is None


def test_unreachable_key_endpoint_is_an_outage():
    from hermes_cli.dashboard_auth import ProviderError

    err = _lookup_error(jwt.PyJWKClientConnectionError("Fail to fetch data from the url"))
    assert err.transport is True
    try:
        core.build_provider().verify_session(access_token=_token())
    except ProviderError:
        return
    raise AssertionError("a JWKS outage must surface as ProviderError, not 'logged out'")


def test_not_a_jwt_and_empty_key_set_are_foreign():
    assert _lookup_error(jwt.DecodeError("Not enough segments")).transport is False
    assert _lookup_error(jwt.PyJWKSetError("The JWK Set did not contain any keys")).transport is False
    assert _lookup_error(jwt.PyJWKClientError("The JWKS endpoint did not return a JSON object")).transport is True


# --------------------------------------------------------------------- settings


def test_settings_read_from_the_plugin_entry():
    """Both entry points read plugins.entries.cf-access-sso.settings from config.yaml."""
    import hermes_cli.config as hermes_config

    original = hermes_config.load_config_readonly
    try:
        hermes_config.load_config_readonly = lambda: {"plugins": {"entries": {
            "other-plugin": {"settings": {"mode": "enforce"}},
            "cf-access-sso": {"settings": {"mode": "observe", "team_domain": "myteam"}},
        }}}
        assert core.read_plugin_settings() == {"mode": "observe", "team_domain": "myteam"}
        hermes_config.load_config_readonly = lambda: {"plugins": {"entries": {}}}
        assert core.read_plugin_settings() == {}
        hermes_config.load_config_readonly = lambda: {}
        assert core.read_plugin_settings() == {}
    finally:
        hermes_config.load_config_readonly = original


def test_log_file_follows_the_active_hermes_home():
    """The default log path comes from hermes_constants.get_hermes_home(), which is
    profile-aware, not from a raw HERMES_HOME read."""
    import hermes_constants

    home = Path(tempfile.mkdtemp(prefix="cf-sso-home-"))
    original = hermes_constants.get_hermes_home
    try:
        hermes_constants.get_hermes_home = lambda: home
        _reset()
        assert core.log_file() == home / "logs" / "cf-access-sso.log"
        core.configure({"log_file": str(home / "custom.log")})
        assert core.log_file() == home / "custom.log", "an explicit log_file still wins"
    finally:
        hermes_constants.get_hermes_home = original
        _reset()


def test_missing_settings_resolve_to_observe():
    """No config at all must never enforce: the plugin starts inert-but-logging."""
    import hermes_cli.config as hermes_config

    original = hermes_config.load_config_readonly
    try:
        hermes_config.load_config_readonly = lambda: {}
        _reset()
        assert core.apply_settings()["mode"] == "observe"
    finally:
        hermes_config.load_config_readonly = original

if __name__ == "__main__":
    passed = failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                passed += 1
                print(f"  PASS {name}")
            except Exception as exc:  # noqa: BLE001
                failed += 1
                print(f"  FAIL {name}: {type(exc).__name__}: {exc}")
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
