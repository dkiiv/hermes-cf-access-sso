"""cf-access-sso plugin: Cloudflare Access as the Hermes dashboard identity.

The plugin manager calls ``register(ctx)`` in every Hermes process and hands the
provider to the dashboard auth gate. The gate then asks the provider about each
request through ``verify_request_auth`` (the request-auth seam). There is no
middleware and nothing to install in the web server.

See ``core.py`` for the design and the fail-closed defaults.
"""

from __future__ import annotations

import importlib.util
import logging
import sys
from pathlib import Path

log = logging.getLogger("cf-access-sso")

_CORE_MODULE = "cf_access_sso_core"


def load_core():
    """Import ``core.py`` once under a fixed module name and return it."""
    module = sys.modules.get(_CORE_MODULE)
    if module is not None:
        return module
    path = Path(__file__).resolve().parent / "core.py"
    spec = importlib.util.spec_from_file_location(_CORE_MODULE, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cf-access-sso: cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[_CORE_MODULE] = module
    spec.loader.exec_module(module)
    return module


def register(ctx) -> None:
    core = load_core()
    resolved = core.apply_settings()
    if resolved.get("mode") == "off":
        log.info("cf-access-sso: mode=off, no provider registered")
        return
    if not core.has_request_auth_seam():
        log.warning("cf-access-sso: this Hermes has no request-auth seam (supports_request_auth), "
                    "so the gate will not consult the provider; the dashboard keeps its other logins")
    ctx.register_dashboard_auth_provider(core.build_provider())
