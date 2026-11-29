"""Dashboard backend for cf-access-sso: one diagnostic route, nothing else.

``/api/plugins/cf-access-sso/status`` sits behind the auth gate like any other
API route and reports the resolved config plus the verified / rejected /
accepted / outage counters. The provider itself is registered by
``__init__.py``; this file adds no middleware and imports no Hermes internals.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from fastapi import APIRouter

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

router = APIRouter()


@router.get("/status")
def get_status() -> dict:
    """Resolved config + counters. Gate-protected: reaching it means you are in."""
    return core.status()
