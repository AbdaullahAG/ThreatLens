"""Checks that keep the version and the configuration template consistent."""

from __future__ import annotations

import re
from pathlib import Path

from src import __version__

ROOT = Path(__file__).resolve().parent.parent


def test_version_is_defined_once():
    pattern = re.compile(r"(?:ThreatLens[/ ]v?|[\"'v])\d+\.\d+\.\d+[\"'\\]")
    offenders = [
        str(path.relative_to(ROOT))
        for path in [ROOT / "main.py", *(ROOT / "src").rglob("*.py")]
        if path != ROOT / "src" / "__init__.py" and pattern.search(path.read_text(encoding="utf-8"))
    ]
    assert offenders == []


def test_changelog_has_a_section_for_the_version():
    assert f"## [{__version__}]" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


def test_key_template_lists_every_setting_and_holds_no_values():
    config_source = (ROOT / "src" / "utils" / "config.py").read_text(encoding="utf-8")
    expected = set(re.findall(r'\bget\("([A-Z_]+)"\)', config_source))
    settings = dict(
        line.split("=", 1)
        for line in (ROOT / "config" / "keys.env.example").read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    )
    assert expected
    assert set(settings) == expected
    assert not any(settings.values())
