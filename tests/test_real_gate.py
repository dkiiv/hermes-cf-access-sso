"""End-to-end: the bridge in front of Hermes's REAL dashboard app and auth gate.

The unit tests prove what the bridge injects; this proves the gate accepts it,
which is the contract that broke once (Hermes stopped reading bare session
cookie names over HTTPS and Access logins looped on /login). It drives
``hermes_cli.web_server.app`` with a TestClient over https and http.

Importing the web server writes into HERMES_HOME, so the check runs in a child
process with a throwaway HERMES_HOME: nothing touches a real install, and the
app and provider registry the other tests use stay untouched.

  python -m pytest tests -q          (runs it with the rest)
  python tests/test_real_gate.py     (plain)
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve()


def test_access_login_through_the_real_gate():
    with tempfile.TemporaryDirectory(prefix="cf-sso-gate-home-") as home:
        env = dict(os.environ, HERMES_HOME=home, CF_SSO_PROBE_HOME=home,
                   PYTHONPATH=os.pathsep.join(p for p in sys.path if p))
        proc = subprocess.run([sys.executable, str(HERE), "--probe"], env=env,
                              capture_output=True, text=True, timeout=600)
    report = "\n".join(line for line in proc.stdout.splitlines()
                       if line.startswith(("PASS", "FAIL", "ERROR")))
    assert proc.returncode == 0, f"{report}\n{proc.stderr[-3000:]}"


def _probe() -> int:
    import importlib.util

    # Never against a real install: the web server would load its plugins
    # (including a deployed copy of this one) and write into its logs.
    home = os.environ.get("HERMES_HOME", "")
    if not home or home != os.environ.get("CF_SSO_PROBE_HOME"):
        print("ERROR --probe runs only inside test_access_login_through_the_real_gate "
              "(it needs a throwaway HERMES_HOME)")
        return 2

    spec = importlib.util.spec_from_file_location("cfsso_unit", HERE.parent / "test_cf_access_sso.py")
    assert spec is not None and spec.loader is not None
    unit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(unit)
    core = unit.core

    from fastapi.testclient import TestClient
    from hermes_cli import web_server
    from hermes_cli.dashboard_auth import clear_providers, register_provider

    unit._setup("enforce")
    clear_providers()
    register_provider(core.build_provider())
    if not core.install_middleware(web_server.app):
        print("ERROR bridge middleware did not install")
        return 1
    web_server.app.state.bound_host = "dash.example.test"
    web_server.app.state.bound_port = 443
    web_server.app.state.auth_required = True

    good = unit._token()
    forged = good[:-4] + ("AAAA" if not good.endswith("AAAA") else "BBBB")
    https, http = "https://dash.example.test", "http://dash.example.test"
    cases = [
        # label, base, headers, status, provider
        ("https + Access assertion", https, {"cf-access-jwt-assertion": good}, 200, "cfaccess"),
        ("https + assertion behind a proxy prefix", https,
         {"cf-access-jwt-assertion": good, "x-forwarded-prefix": "/hermes"}, 200, "cfaccess"),
        ("http (LAN) + Access assertion", http, {"cf-access-jwt-assertion": good}, 200, "cfaccess"),
        ("https + stale bare cookie + assertion", https,
         {"cf-access-jwt-assertion": good, "cookie": "hermes_session_at=stale"}, 200, "cfaccess"),
        ("https + planted __Secure- cookie + assertion", https,
         {"cf-access-jwt-assertion": good, "cookie": "__Secure-hermes_session_at=junk"}, 200, "cfaccess"),
        ("https + no assertion", https, {}, 401, None),
        ("https + forged assertion", https, {"cf-access-jwt-assertion": forged}, 401, None),
        ("https + email off the allowlist", https,
         {"cf-access-jwt-assertion": unit._token(email="intruder@example.com")}, 401, None),
    ]
    from hermes_cli.dashboard_auth.cookies import read_session_cookies
    from starlette.requests import Request

    def gate_reads_browser_cookie(cookie: str) -> bool:
        scope = {"type": "http", "scheme": "https", "server": ("dash.example.test", 443), "path": "/",
                 "headers": [(b"cookie", cookie.encode())]}
        return read_session_cookies(Request(scope))[0] is not None

    failed = 0
    for label, base, headers, want_status, want_provider in cases:
        if "cookie" in headers and gate_reads_browser_cookie(headers["cookie"]):
            # Hermes <= 0.22.5 reads every name variant over HTTPS, so this cookie is
            # a session in play: the bridge leaves it alone and the gate handles it.
            print(f"SKIP {label}: this Hermes reads that cookie itself")
            continue
        response = TestClient(web_server.app, base_url=base).get(
            "/api/auth/me", headers=headers, follow_redirects=False)
        try:
            provider = response.json().get("provider")
        except Exception:
            provider = None
        ok = response.status_code == want_status and (
            want_provider is None or provider == want_provider)
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'} {label}: {response.status_code} provider={provider}")
    return 1 if failed else 0


if __name__ == "__main__":
    if "--probe" in sys.argv:
        sys.exit(_probe())
    try:
        test_access_login_through_the_real_gate()
    except AssertionError as exc:
        print(f"  FAIL test_access_login_through_the_real_gate\n{exc}")
        sys.exit(1)
    print("  PASS test_access_login_through_the_real_gate")
