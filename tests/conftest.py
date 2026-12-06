# -*- coding: utf-8 -*-
"""Pytest configuration ensuring complete storage isolation from ~/.local_password_vault."""
from __future__ import annotations

import os
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def isolate_passwordvault_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Direct all tests to a dedicated temporary vault directory unless already overridden."""
    if not os.environ.get("PASSWORDVAULT_DIR"):
        isolated = tmp_path / ".isolated_vault"
        isolated.mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv("PASSWORDVAULT_DIR", str(isolated))
