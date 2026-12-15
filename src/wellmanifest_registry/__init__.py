"""Wellmanifest Registry: declarative Policy DSL v1.1 registry compiler and fail-closed runtime reader."""

from __future__ import annotations

from .parser import RegistryError
from .runtime import (
    RegistryProjection,
    load_projection,
    resolve_projection,
    resolve_projection_report,
    verify_projection,
)

__version__ = "0.3.0"
__all__ = [
    "RegistryError",
    "RegistryProjection",
    "__version__",
    "load_projection",
    "resolve_projection",
    "resolve_projection_report",
    "verify_projection",
]
