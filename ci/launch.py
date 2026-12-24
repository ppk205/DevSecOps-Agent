"""Install missing local dependencies, then launch the app.

Standard library only, so the system Python can run it before ``.venv`` exists.

    python ci/launch.py setup        install everything, launch nothing
    python ci/launch.py              web UI at http://127.0.0.1:8000/app/
    python ci/launch.py web ARGS     ``serve`` with ARGS instead of the defaults
    python ci/launch.py go ARGS      Go CLI (for example ``go tui`` or ``go scan-list``)
    python ci/launch.py cli ARGS     Python CLI
    python ci/launch.py scanners DIR only place Gitleaks and Trivy in DIR (Dockerfile)

Each step only runs when something is missing or older than its sources:
``uv sync --frozen --inexact --extra scanners`` for Python packages, ``npm ci`` and
``npm run build`` for the web UI, ``ci/build_native.py`` for the Go binary. Gitleaks
and Trivy go in the virtualenv's script folder. uv, Node.js and Go are taken from PATH
when present and otherwise downloaded into ``.tools``. Every download is a pinned
release checked against its SHA-256. Nothing here needs administrator rights.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web-ui"
EXE = ".exe" if sys.platform == "win32" else ""
GO_BINARY = ROOT / "bin" / f"devsecops-agent-go{EXE}"

TOOLS = ROOT / ".tools"

# Hashes come from each release's published checksums. Keep Gitleaks and Trivy at the
# versions in ci/install_action.py, and uv and Go at those in .github/workflows/checks.yml.
_UV = "https://github.com/astral-sh/uv/releases/download/0.12.17/uv-"
_NODE = "https://nodejs.org/dist/v24.24.0/node-v24.24.0-"
_GO = "https://go.dev/dl/go1.27.1."
_GITLEAKS = "https://github.com/gitleaks/gitleaks/releases/download/v8.24.2/gitleaks_8.24.2_"
_TRIVY = "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_"
RELEASES: dict[str, dict[str, tuple[str, str]]] = {
    "uv": {
        "linux-x64": (
            _UV + "x86_64-unknown-linux-gnu.tar.gz",
            "fa82fd8dde8e8eefdecada6aa0889666556cfceb690d06e0c3bca49eb3070a63",
        ),
        "linux-arm64": (
            _UV + "aarch64-unknown-linux-gnu.tar.gz",
            "d636d1b678e9e7f367ecb22b46bd1cabbed234d6bc3b4d96365d2b507f72f86c",
        ),
        "darwin-x64": (
            _UV + "x86_64-apple-darwin.tar.gz",
            "8dcf05a8c809bb3c471d2b614788ba27a6e41298fc8c31ac84b5f4339fd468e5",
        ),
        "darwin-arm64": (
            _UV + "aarch64-apple-darwin.tar.gz",
            "85f00cbdc6dd3e97eba4c31b4d014375a9fdfe8f570023b84e5102fc3456896b",
        ),
        "win-x64": (
            _UV + "x86_64-pc-windows-msvc.zip",
            "a252121d5b59398fcb137c6ea448176459a44010f33f67e0072305a637119ca7",
        ),
    },
    "node": {
        "linux-x64": (
            _NODE + "linux-x64.tar.gz",
            "dde10a3a9dc4b3a942ecd0aef322dd9ed3ad869eebe7988cfba8101efd6ea937",
        ),
        "linux-arm64": (
            _NODE + "linux-arm64.tar.gz",
            "b6f6681e3560e4d61ffbcd6686e25640624276f4b6b28015647bbeee0fb9a5a8",
        ),
        "darwin-x64": (
            _NODE + "darwin-x64.tar.gz",
            "584e8ea7a28ae61bd74d550c23883026b6febf7c0def35588a0ff62128875272",
        ),
        "darwin-arm64": (
            _NODE + "darwin-arm64.tar.gz",
            "a729e07b7a04780eaf657544ab0a6d6c25a64a06f835cbc4caf50d9fe4126e14",
        ),
        "win-x64": (
            _NODE + "win-x64.zip",
            "97cde0e6f2bfc44422cdb37ea507ca06f257b8bd70852ee532d44684e46561fc",
        ),
    },
    "go": {
        "linux-x64": (
            _GO + "linux-amd64.tar.gz",
            "63d339f0da5ab53635a56f2490a7984dfe12dfcff22ad749f63edaf590168445",
        ),
        "linux-arm64": (
            _GO + "linux-arm64.tar.gz",
            "3450b45a3f9ee8568792736a5c5e70a1f2e9b36c35a8f74958c03e51d7d92bec",
        ),
        "darwin-x64": (
            _GO + "darwin-amd64.tar.gz",
            "8f8f52c6649542cf027bbc9b9c68d1ec042f9f34808a40413f0b8b3f66f3caa4",
        ),
        "darwin-arm64": (
            _GO + "darwin-arm64.tar.gz",
            "ee215d57e0ec269c60cc9ceca68e6bda321ba9ee5afe24f4b0988703c2d87d12",
        ),
        "win-x64": (
            _GO + "windows-amd64.zip",
            "a3911b5e0e1b1053f25ed0675f4c1c6aad1e2bfcf253df2b9be4caabd2edd95d",
        ),
    },
    "gitleaks": {
        "linux-x64": (
            _GITLEAKS + "linux_x64.tar.gz",
            "fa0500f6b7e41d28791ebc680f5dd9899cd42b58629218a5f041efa899151a8e",
        ),
        "linux-arm64": (
            _GITLEAKS + "linux_arm64.tar.gz",
            "574a6d52573c61173add7ddb5e3cc68c0e82cb0735818a1eeb9a0a2de1643fbc",
        ),
        "darwin-x64": (
            _GITLEAKS + "darwin_x64.tar.gz",
            "bc3c46f8039ba716ba8461fa6745c9d1cfb90ca2f5f881d8d0cf66b7ba7b742c",
        ),
        "darwin-arm64": (
            _GITLEAKS + "darwin_arm64.tar.gz",
            "90d13686937ac7429b97a3acbf1e1d0ce90d92ae2d0cf46a690bd8ae5230bea0",
        ),
        "win-x64": (
            _GITLEAKS + "windows_x64.zip",
            "cc47fdc0364964e2d346fbbcbe4cc87f34d490b2647508fb05930d0ec2fbff07",
        ),
    },
    "trivy": {
        "linux-x64": (
            _TRIVY + "Linux-64bit.tar.gz",
            "bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf",
        ),
        "linux-arm64": (
            _TRIVY + "Linux-ARM64.tar.gz",
            "ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3",
        ),
        "darwin-x64": (
            _TRIVY + "macOS-64bit.tar.gz",
            "e08bb9ea449ecf66c6bfb03cbb8697c503ff33d35fc585c9747e3eaeb7ed4c7b",
        ),
        "darwin-arm64": (
            _TRIVY + "macOS-ARM64.tar.gz",
            "ae7ea358326960406b703c77b2ac490190797d80b306b5b50c2a27221da0a5b8",
        ),
        "win-x64": (
            _TRIVY + "windows-64bit.zip",
            "691f737a7e5566a673c3a74dab9160552ec32101e953b659e5c77443d16dddb6",
        ),
    },
}


def step(message: str) -> None:
    print(f"[launch] {message}", flush=True)


def run(command: list[str | Path], **kwargs) -> None:
    subprocess.run([str(part) for part in command], check=True, **kwargs)


def newest(*sources: Path) -> float:
    times = [0.0]
    for source in sources:
        if source.is_file():
            times.append(source.stat().st_mtime)
        elif source.is_dir():
            times.extend(p.stat().st_mtime for p in source.rglob("*") if p.is_file())
    return max(times)


def stale(target: Path, *sources: Path) -> bool:
    return not target.exists() or newest(*sources) > target.stat().st_mtime


def platform_key(system: str = sys.platform, machine: str = "") -> str | None:
    os_name = {"win32": "win", "linux": "linux", "darwin": "darwin"}.get(system)
    arch = {"amd64": "x64", "x86_64": "x64", "arm64": "arm64", "aarch64": "arm64"}.get(
        (machine or platform.machine()).lower()
    )
    return f"{os_name}-{arch}" if os_name and arch else None


def download(name: str, key: str | None, directory: Path) -> Path:
    """Fetch the pinned archive of ``name`` into ``directory`` and verify it."""
    if key not in RELEASES[name]:
        raise ValueError(f"no pinned {name} build for this platform")
    url, expected = RELEASES[name][key]
    archive = directory / url.rsplit("/", 1)[1]
    urllib.request.urlretrieve(url, archive)
    digest = hashlib.sha256()
    with archive.open("rb") as stream:
        while block := stream.read(1 << 20):
            digest.update(block)
    if digest.hexdigest() != expected:
        raise ValueError(f"checksum mismatch for {archive.name}")
    return archive


def install_binary(name: str, directory: Path, key: str | None) -> Path:
    """Place the single executable ``name`` from its release archive in ``directory``."""
    with tempfile.TemporaryDirectory() as temporary:
        archive = download(name, key, Path(temporary))
        if archive.suffix == ".zip":
            member = f"{name}.exe"
            with zipfile.ZipFile(archive) as bundle:
                data = bundle.read(member)
        else:
            member = name
            with tarfile.open(archive) as bundle:
                entries = [m for m in bundle if m.isfile() and Path(m.name).name == member]
                stream = bundle.extractfile(entries[0]) if entries else None
                if stream is None:
                    raise ValueError(f"{member} missing from {archive.name}")
                data = stream.read()
    directory.mkdir(parents=True, exist_ok=True)
    binary = directory / member
    binary.write_bytes(data)
    binary.chmod(0o755)
    return binary


def install_sdk(name: str, key: str | None) -> Path:
    """Unpack a release tree as ``.tools/<name>``; an existing folder is never replaced."""
    TOOLS.mkdir(parents=True, exist_ok=True)
    target = TOOLS / name
    with tempfile.TemporaryDirectory(dir=TOOLS) as temporary:
        archive = download(name, key, Path(temporary))
        unpacked = Path(temporary) / "unpacked"
        if archive.suffix == ".zip":
            with zipfile.ZipFile(archive) as bundle:
                bundle.extractall(unpacked)
        else:
            with tarfile.open(archive) as bundle:
                bundle.extractall(unpacked, filter="data")
        (top,) = unpacked.iterdir()
        top.rename(target)
    return target


def venv_python() -> Path:
    venv = Path(os.environ.get("UV_PROJECT_ENVIRONMENT") or ROOT / ".venv")
    if not venv.is_absolute():
        venv = ROOT / venv
    return venv / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")


def ensure_python() -> Path:
    python = venv_python()
    local = TOOLS / "uv" / f"uv{EXE}"
    uv: str | Path | None = shutil.which("uv") or (local if local.exists() else None)
    if not uv:
        step(f"installing uv into {local.parent}")
        try:
            uv = install_binary("uv", local.parent, platform_key())
        except (OSError, ValueError) as error:
            if not python.exists():
                sys.exit(f"[launch] uv is required to create the environment: {error}")
            step(f"uv not installed ({error}); using the existing environment without syncing")
            return python
    # --inexact keeps extras already installed in the environment, such as dev tools.
    step("syncing Python packages from uv.lock")
    run([uv, "sync", "--frozen", "--inexact", "--extra", "scanners"], cwd=ROOT)
    return python


def node_supported(version: str) -> bool:
    """Match the ``engines`` range of the locked Vite: ^20.19.0 || >=22.12.0."""
    match = re.match(r"v(\d+)\.(\d+)\.", version)
    if not match:
        return False
    found = (int(match[1]), int(match[2]))
    return (20, 19) <= found < (21, 0) or found >= (22, 12)


def node_works() -> bool:
    node = shutil.which("node")
    if not node or not shutil.which("npm"):
        return False
    result = subprocess.run([node, "--version"], capture_output=True, text=True, check=False)
    return node_supported(result.stdout)


def ensure_npm() -> str:
    """Return npm, putting the ``.tools`` Node first on PATH when the system has no usable one."""
    if not node_works():
        home = TOOLS / "node"
        folder = home if sys.platform == "win32" else home / "bin"
        if not (folder / f"node{EXE}").exists():
            step(f"installing Node.js into {home}")
            try:
                install_sdk("node", platform_key())
            except (OSError, ValueError) as error:
                sys.exit(f"[launch] Node.js 20.19+ or 22.12+ is required for the web UI: {error}")
        os.environ["PATH"] = f"{folder}{os.pathsep}{os.environ.get('PATH', '')}"
    npm = shutil.which("npm")
    if not npm or not node_works():
        sys.exit("[launch] Node.js 20.19+ or 22.12+ is required for the web UI")
    return npm


def ensure_web() -> None:
    lock = WEB / "package-lock.json"
    if stale(WEB / "node_modules" / ".package-lock.json", lock):
        npm = ensure_npm()
        step("installing web UI packages (npm ci)")
        run([npm, "ci"], cwd=WEB)
    sources = [WEB / name for name in ("src", "index.html", "vite.config.ts", "package.json")]
    if stale(WEB / "dist" / "index.html", lock, *sources):
        npm = ensure_npm()
        step("building the web UI (npm run build)")
        run([npm, "run", "build"], cwd=WEB)


def ensure_go() -> None:
    sources = [ROOT / name for name in ("cmd", "internal", "go.mod", "go.sum")]
    if not stale(GO_BINARY, *sources):
        return
    local = TOOLS / "go" / "bin" / f"go{EXE}"
    go = shutil.which("go") or (str(local) if local.exists() else None)
    if not go:
        step(f"installing the Go SDK into {TOOLS / 'go'}")
        try:
            install_sdk("go", platform_key())
        except (OSError, ValueError) as error:
            if GO_BINARY.exists():
                step(f"Go SDK not installed ({error}); using the existing, older Go binary")
                return
            sys.exit(f"[launch] Go 1.26+ is required to build the Go client: {error}")
        go = str(local)
    step("building the Go binary")
    run([sys.executable, ROOT / "ci" / "build_native.py", "--go", go], cwd=ROOT)


def ensure_scanner(name: str, directory: Path) -> bool:
    # Scanners also look in the interpreter's script folder (scanners/platform.py).
    if shutil.which(name) or (directory / f"{name}{EXE}").exists():
        return True
    step(f"installing {name} into {directory}")
    try:
        install_binary(name, directory, platform_key())
    except (OSError, ValueError) as error:
        step(f"{name} not installed ({error}); scans will report it as unavailable")
        return False
    return True


def ensure_scanners(directory: Path) -> bool:
    # A list, not a generator: one failed download must not skip the other tool.
    installed = [ensure_scanner(name, directory) for name in ("gitleaks", "trivy")]
    return all(installed)


def main(argv: list[str]) -> int:
    mode, args = (argv[0], argv[1:]) if argv else ("web", [])
    if mode not in {"setup", "web", "go", "cli", "scanners"}:
        sys.exit(f"[launch] unknown mode {mode!r}; use setup, web, go, cli or scanners")
    if mode == "scanners":
        if len(args) != 1:
            sys.exit("[launch] usage: python ci/launch.py scanners DIR")
        return int(not ensure_scanners(Path(args[0])))
    python = ensure_python()
    scanners = ensure_scanners(python.parent)
    if not shutil.which("git"):
        step("git not found; repository URLs and commit checks need it (apt install git)")
    if mode == "setup":
        ensure_web()
        step("setup complete" if scanners else "setup finished with missing scanners")
        return 0 if scanners else 1
    env = dict(os.environ)
    if mode == "web":
        ensure_web()
        env["DEVSECOPS_NATIVE"] = "python"
        command = [python, "-m", "vulnscan.cli.main", "serve"]
        command += args or ["--host", "127.0.0.1", "--port", "8000"]
        if not args:
            step("web UI: http://127.0.0.1:8000/app/ (Ctrl+C to stop)")
    elif mode == "go":
        ensure_go()
        env["DEVSECOPS_PYTHON"] = str(python)
        command = [GO_BINARY, *args]
    else:
        command = [python, "-m", "vulnscan.cli.main", *args]
    try:
        return subprocess.run([str(part) for part in command], env=env, check=False).returncode
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
