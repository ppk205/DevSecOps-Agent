import hashlib
import importlib.util
import io
import os
import tarfile
import zipfile
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("launch", Path(__file__).parents[2] / "ci/launch.py")
assert spec is not None and spec.loader is not None
launch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launch)


def test_stale_when_target_missing_or_older(tmp_path):
    source = tmp_path / "src" / "a.ts"
    source.parent.mkdir()
    source.write_text("x")
    target = tmp_path / "dist" / "index.html"
    assert launch.stale(target, source.parent)

    target.parent.mkdir()
    target.write_text("built")
    os.utime(source, (1, 1))
    assert not launch.stale(target, source.parent)

    os.utime(target, (0, 0))
    assert launch.stale(target, source.parent)


@pytest.mark.parametrize(
    ("system", "machine", "key"),
    [
        ("win32", "AMD64", "win-x64"),
        ("linux", "x86_64", "linux-x64"),
        ("linux", "aarch64", "linux-arm64"),
        ("darwin", "arm64", "darwin-arm64"),
        ("freebsd", "x86_64", None),
        ("linux", "riscv64", None),
    ],
)
def test_platform_key(system, machine, key):
    assert launch.platform_key(system, machine) == key


@pytest.mark.parametrize("name", ["uv", "node", "go", "gitleaks", "trivy"])
def test_downloads_are_pinned_for_supported_platforms(name):
    assert {"linux-x64", "linux-arm64", "darwin-x64", "darwin-arm64", "win-x64"} <= set(
        launch.RELEASES[name]
    )
    for url, digest in launch.RELEASES[name].values():
        assert url.startswith("https://") and "latest" not in url
        assert len(bytes.fromhex(digest)) == 32


def _zip(files):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as bundle:
        for name, data in files.items():
            bundle.writestr(name, data)
    return archive.getvalue()


def _tar(files):
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as bundle:
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.size, member.mode = len(data), 0o755
            bundle.addfile(member, io.BytesIO(data))
    return archive.getvalue()


def _serve(monkeypatch, name, key, extension, payload, digest=None):
    monkeypatch.setattr(
        launch.urllib.request, "urlretrieve", lambda url, path: Path(path).write_bytes(payload)
    )
    release = (
        f"https://example.test/{name}{extension}",
        digest or hashlib.sha256(payload).hexdigest(),
    )
    monkeypatch.setitem(launch.RELEASES, name, {key: release})


def test_checksum_mismatch_installs_nothing(tmp_path, monkeypatch):
    _serve(monkeypatch, "gitleaks", "win-x64", ".zip", _zip({"gitleaks.exe": b"bad"}), "0" * 64)
    with pytest.raises(ValueError, match="checksum"):
        launch.install_binary("gitleaks", tmp_path, "win-x64")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    ("key", "extension", "payload", "installed"),
    [
        ("win-x64", ".zip", _zip({"uv.exe": b"binary"}), "uv.exe"),
        ("linux-x64", ".tar.gz", _tar({"uv-linux/uvx": b"no", "uv-linux/uv": b"binary"}), "uv"),
    ],
)
def test_binary_is_installed_from_flat_or_nested_archive(
    tmp_path, monkeypatch, key, extension, payload, installed
):
    _serve(monkeypatch, "uv", key, extension, payload)
    binary = launch.install_binary("uv", tmp_path / "bin", key)
    assert binary == tmp_path / "bin" / installed
    assert binary.read_bytes() == b"binary"


def test_unsupported_platform_is_reported(tmp_path):
    with pytest.raises(ValueError, match="no pinned"):
        launch.install_binary("uv", tmp_path, None)


def test_sdk_drops_the_versioned_top_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(launch, "TOOLS", tmp_path / ".tools")
    _serve(monkeypatch, "node", "linux-x64", ".tar.gz", _tar({"node-v1/bin/node": b"node"}))
    assert launch.install_sdk("node", "linux-x64") == tmp_path / ".tools" / "node"
    assert (tmp_path / ".tools/node/bin/node").read_bytes() == b"node"
    assert [p.name for p in (tmp_path / ".tools").iterdir()] == ["node"]


def test_sdk_never_replaces_an_existing_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(launch, "TOOLS", tmp_path)
    (tmp_path / "go").mkdir()
    (tmp_path / "go" / "mine.txt").write_text("keep")
    _serve(monkeypatch, "go", "linux-x64", ".tar.gz", _tar({"go/bin/go": b"go"}))
    with pytest.raises(OSError):
        launch.install_sdk("go", "linux-x64")
    assert (tmp_path / "go" / "mine.txt").read_text() == "keep"


@pytest.mark.parametrize(
    ("version", "supported"),
    [
        ("v18.19.1", False),
        ("v20.18.0", False),
        ("v20.19.0", True),
        ("v21.7.0", False),
        ("v22.11.0", False),
        ("v22.12.0", True),
        ("v24.24.0", True),
        ("garbage", False),
    ],
)
def test_node_version_matches_what_vite_accepts(version, supported):
    assert launch.node_supported(version) is supported


def test_existing_environment_is_used_when_uv_cannot_be_downloaded(tmp_path, monkeypatch):
    python = tmp_path / "python"
    python.write_text("")
    monkeypatch.setattr(launch, "venv_python", lambda: python)
    monkeypatch.setattr(launch, "TOOLS", tmp_path / ".tools")
    monkeypatch.setattr(launch.shutil, "which", lambda name: None)

    def offline(*args):
        raise OSError("offline")

    monkeypatch.setattr(launch, "install_binary", offline)
    assert launch.ensure_python() == python
    python.unlink()
    with pytest.raises(SystemExit, match="offline"):
        launch.ensure_python()


@pytest.mark.parametrize(("available", "code"), [(True, 0), (False, 1)])
def test_setup_installs_without_launching(monkeypatch, available, code):
    called = []
    monkeypatch.setattr(launch, "ensure_python", lambda: called.append("python") or Path("python"))
    monkeypatch.setattr(launch, "ensure_web", lambda: called.append("web"))
    monkeypatch.setattr(
        launch, "ensure_scanner", lambda name, directory: called.append(name) or available
    )
    monkeypatch.setattr(launch.subprocess, "run", lambda *a, **k: pytest.fail("launched"))
    assert launch.main(["setup"]) == code
    assert called == ["python", "gitleaks", "trivy", "web"]
