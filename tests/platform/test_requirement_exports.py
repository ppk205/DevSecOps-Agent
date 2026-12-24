"""``ci/install_action.py`` and the Dockerfile install this export, then the app with --no-deps."""

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).parents[2]


def test_scanner_export_contains_every_declared_dependency():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    declared = {re.split(r"[\[<>=!~ ;]", item)[0].lower() for item in project["dependencies"]}
    export = (ROOT / "requirements-scanners.lock").read_text(encoding="utf-8")
    exported = {name.lower() for name in re.findall(r"^([\w.-]+)==", export, re.MULTILINE)}
    assert declared - exported == set()
