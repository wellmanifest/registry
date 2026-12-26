"""Tests for wellmanifest-registry CLI --version introspection."""

from __future__ import annotations

import pytest

from wellmanifest_registry import __version__
from wellmanifest_registry.cli import main


def test_cli_reports_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    out = capsys.readouterr().out.strip()
    assert out.startswith(f"wellmanifest-registry {__version__} (installed: ")
