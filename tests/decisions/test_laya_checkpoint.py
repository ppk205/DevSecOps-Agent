"""The Hub repository bundles sibling checkpoints that are never loaded."""

import sys
from fnmatch import fnmatch
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from vulnscan.cli.main import app
from vulnscan.decisions import model_worker
from vulnscan.decisions.protocol import MODEL_ID, MODEL_REVISION


@pytest.fixture
def downloads(monkeypatch, tmp_path):
    calls = []
    snapshot = tmp_path / MODEL_REVISION
    snapshot.mkdir()

    def snapshot_download(**kwargs):
        calls.append(kwargs)
        return str(snapshot)

    hub = SimpleNamespace(snapshot_download=snapshot_download)
    monkeypatch.setitem(sys.modules, "huggingface_hub", hub)
    return calls


def test_only_the_root_checkpoint_is_downloaded(downloads):
    _, identity = model_worker._checkpoint(MODEL_ID, MODEL_REVISION)
    assert identity == MODEL_REVISION
    patterns = downloads[0]["allow_patterns"]

    def wanted(name):
        return any(fnmatch(name, pattern) for pattern in patterns)

    for name in ("model.safetensors", "rl_agent_config.json", "tokenizer/tokenizer.json"):
        assert wanted(name)
    assert wanted("encoder/config.json")
    for name in ("multilingual/model.safetensors", "typed-decisions/tokenizer/tokenizer.json"):
        assert not wanted(name)


def test_laya_check_loads_the_pinned_revision(downloads, monkeypatch):
    loaded = []
    laya = SimpleNamespace(VERSION="test", load=lambda path: loaded.append(path) or object())
    monkeypatch.setitem(sys.modules, "laya", laya)
    result = CliRunner().invoke(app, ["laya-check", "--load-model"])
    assert result.exit_code == 0, result.output
    assert downloads[0]["revision"] == MODEL_REVISION
    assert loaded[0].endswith(MODEL_REVISION)
