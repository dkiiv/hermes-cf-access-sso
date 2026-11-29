"""cf-access-sso verification + request-auth tests.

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
import os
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


# --------------------------------------------------------------------- request auth


def _request(headers=None, path="/api/sessions"):
    """A real Starlette Request, the type the gate hands verify_request_auth."""
    from starlette.requests import Request

    raw = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    return Request({"type": "http", "method": "GET", "path": path, "raw_path": path.encode(),
                    "query_string": b"", "headers": raw, "client": ("127.0.0.1", 50000),
                    "server": ("127.0.0.1", 9119), "scheme": "http", "root_path": ""})


def _ask(headers=None):
    return core.build_provider().verify_request_auth(request=_request(headers))


def test_enforce_returns_a_request_scoped_session():
    _setup("enforce")
    token = _token()
    session = _ask({"Cf-Access-Jwt-Assertion": token})
    claims = jwt.decode(token, PUB_A, algorithms=["RS256"], audience=[AUD], issuer=ISS)
    assert session.provider == "cfaccess"
    assert session.email == EMAIL and session.user_id == "user-sub-123"
    assert session.expires_at == claims["exp"], "expires_at is the assertion's exp"
    assert session.issuer == ISS


def test_session_carries_no_tokens():
    """Request-scoped: nothing for the gate to put in a cookie, nothing to refresh."""
    _setup("enforce")
    session = _ask({"Cf-Access-Jwt-Assertion": _token()})
    assert session.access_token == "" and session.refresh_token == ""


def test_header_name_is_case_insensitive():
    _setup("enforce")
    assert _ask({"CF-ACCESS-JWT-ASSERTION": _token()}) is not None


def test_observe_admits_nobody():
    _setup("observe")
    assert _ask({"Cf-Access-Jwt-Assertion": _token()}) is None
    assert core.status()["seen"]["verified"] >= 1


def test_no_assertion_returns_none():
    _setup("enforce")
    assert _ask() is None
    assert _ask({"Cookie": "hermes_session_at=whatever"}) is None


def test_forged_assertion_returns_none():
    _setup("enforce")
    forged = jwt.encode({"iss": ISS, "aud": [AUD], "sub": "x", "email": EMAIL, "type": "app",
                         "iat": int(time.time()), "exp": int(time.time()) + 60},
                        _key_b, algorithm="RS256")
    assert _ask({"Cf-Access-Jwt-Assertion": forged}) is None


def test_mode_off_returns_none():
    _setup("enforce")
    core.configure({"mode": "off"})
    assert _ask({"Cf-Access-Jwt-Assertion": _token()}) is None


def test_request_is_not_modified():
    """No cookie injection any more: the provider only reads the request."""
    _setup("enforce")
    request = _request({"Cf-Access-Jwt-Assertion": _token(), "Cookie": "theme=mono"})
    before = list(request.scope["headers"])
    assert core.build_provider().verify_request_auth(request=request) is not None
    assert request.scope["headers"] == before


def test_accept_is_logged_once_per_assertion():
    _setup("enforce")
    core._ACCEPT_LOGGED.clear()
    LOG_FILE.unlink(missing_ok=True)
    token = _token()
    for _ in range(5):
        assert _ask({"Cf-Access-Jwt-Assertion": token}) is not None
    lines = [line for line in LOG_FILE.read_text().splitlines() if '"accept"' in line]
    assert len(lines) == 1
    assert token not in LOG_FILE.read_text(), "the assertion is a credential: not logged by default"


def test_org_token_rejected():
    assert _rejects(_token(type="org"))


def test_provider_is_not_a_login_option():
    """Access already ran the IdP login. The provider is never on the login page,
    never asked about cookies, and refuses to start a Hermes-side login."""
    from hermes_cli.dashboard_auth import ProviderError

    _setup()
    provider = core.build_provider()
    assert provider.supports_request_auth is True
    assert provider.supports_session is False and provider.interactive_login is False
    assert provider.supports_password is False, "a password provider would suppress the gate's auto-SSO"
    assert provider.verify_session(access_token=_token()) is None
    try:
        provider.start_login(redirect_uri="https://x/auth/callback")
    except ProviderError:
        return
    raise AssertionError("start_login must refuse")


def test_provider_protocol_compliance():
    from hermes_cli.dashboard_auth import assert_protocol_compliance

    _setup()
    assert_protocol_compliance(type(core.build_provider()))


def test_verify_request_auth_contract_for_junk():
    """None (never an exception) for anything that is not a valid assertion, so
    the gate falls through to the password login."""
    _setup()
    for junk in ("not-a-jwt", "a.b.c", "", " ", _token(email="nope@example.com"), _token(aud=["x"])):
        assert _ask({"Cf-Access-Jwt-Assertion": junk}) is None, junk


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
    assert _ask({"Cf-Access-Jwt-Assertion": _token()}) is None


def test_unreachable_key_endpoint_is_an_outage():
    from hermes_cli.dashboard_auth import ProviderError

    err = _lookup_error(jwt.PyJWKClientConnectionError("Fail to fetch data from the url"))
    assert err.transport is True
    try:
        _ask({"Cf-Access-Jwt-Assertion": _token()})
    except ProviderError:
        pass
    else:
        raise AssertionError("a JWKS outage must surface as ProviderError (503), not 'not logged in'")
    # Observe mode admits nobody either way, so an outage there is just logged.
    core.configure({"mode": "observe"})
    assert _ask({"Cf-Access-Jwt-Assertion": _token()}) is None
    assert _ask() is None, "no header never touches the key endpoint"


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


# --------------------------------------------------------------------- public surfaces only


_FORBIDDEN = ("hermes_cli.web_server", "add_middleware", "_plugin_settings_entry", "plugins.dashboard_auth")


def test_no_core_internals_in_the_plugin():
    """The port's point: no middleware, no web_server import, no private helpers."""
    import ast

    for path in sorted([*PLUGIN_DIR.glob("*.py"), *(PLUGIN_DIR / "dashboard").glob("*.py")]):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""] + [f"{node.module}.{a.name}" for a in node.names]
            elif isinstance(node, ast.Attribute):
                names = [node.attr]
            for name in names:
                assert not any(bad in name for bad in _FORBIDDEN), f"{path.name}:{node.lineno} uses {name}"


def test_hermes_plugins_validate_is_clean():
    """`hermes plugins validate` passes with no private-core-import warning.
    Skipped where no `hermes` executable sits next to this Python."""
    import shutil
    import subprocess

    exe = Path(sys.executable).with_name("hermes")
    if not exe.exists():
        found = shutil.which("hermes")
        if not found:
            print("    (skipped: no hermes executable)")
            return
        exe = Path(found)
    home = Path(tempfile.mkdtemp(prefix="cf-sso-validate-"))
    # Validate exactly what installs: the plugin files, not tests or a checkout beside them.
    plugin = home / "cf-access-sso"
    plugin.mkdir()
    for name in ("__init__.py", "core.py", "plugin.yaml", "README.md", "LICENSE"):
        shutil.copy(PLUGIN_DIR / name, plugin / name)
    shutil.copytree(PLUGIN_DIR / "dashboard", plugin / "dashboard",
                    ignore=shutil.ignore_patterns("__pycache__"))
    out = subprocess.run([str(exe), "plugins", "validate", str(plugin)], capture_output=True,
                         text=True, timeout=300, env={**os.environ, "HERMES_HOME": str(home)})
    text = out.stdout + out.stderr
    assert out.returncode == 0 and "Validation passed" in text, text[-2000:]
    assert "private core imports" not in text, text[-2000:]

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
