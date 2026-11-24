"""Web-server entry point for cf-access-sso.

The dashboard imports this file while ``hermes_cli.web_server`` is still
executing (its own module body mounts plugin APIs), which is the only moment the
middleware stack can still be extended. So this module does three things and
nothing else: load ``core``, read the plugin settings, install the bridge
outside the auth gate.

The router it exposes is diagnostic only. ``/api/plugins/cf-access-sso/status``
sits behind the gate like any other API route and reports the resolved config
plus the last verified/rejected/injected counters.
"""

from __future__ import annotations

import importlib.util
import logging
import sys
from pathlib import Path

from fastapi import APIRouter

log = logging.getLogger("cf-access-sso")

_CORE_MODULE = "cf_access_sso_core"


def _load_core():
    module = sys.modules.get(_CORE_MODULE)
    if module is not None:
        return module
    path = Path(__file__).resolve().parent.parent / "core.py"
    spec = importlib.util.spec_from_file_location(_CORE_MODULE, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cf-access-sso: cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[_CORE_MODULE] = module
    spec.loader.exec_module(module)
    return module


core = _load_core()
core.apply_settings()

try:
    import hermes_cli.web_server as _web_server

    core.install_middleware(getattr(_web_server, "app", None))
except Exception as exc:  # never take the dashboard down over the bridge
    log.warning("cf-access-sso: middleware install failed: %s", exc)

router = APIRouter()


@router.get("/status")
def get_status() -> dict:
    """Resolved config + counters. Gate-protected: reaching it means you are in."""
    return core.status()
