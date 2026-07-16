"""Source acquisition for the SAST engine — GitHub repos and uploaded archives.

Hardened for untrusted input:
  * Code is read into memory only — never extracted to disk, never executed.
  * Hard caps on archive size, file count, and per-file size (zip-bomb defence).
  * Binary / vendored / VCS directories are skipped.
  * Entry names are treated as opaque strings (no path is ever used for FS access),
    so archive path-traversal ("zip slip") is structurally impossible here.
"""
from __future__ import annotations

import io
import re
import zipfile
from urllib.parse import urlparse

import httpx

MAX_ARCHIVE_BYTES = 60 * 1024 * 1024   # 60 MB download / upload cap
MAX_FILES = 4000
MAX_FILE_BYTES = 1 * 1024 * 1024       # 1 MB per file
MAX_TOTAL_TEXT = 40 * 1024 * 1024      # 40 MB decompressed text cap

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build", "__pycache__", ".venv",
    "venv", "site-packages", ".next", ".nuxt", "target", "bin", "obj", ".idea",
    ".mypy_cache", ".pytest_cache", "coverage", ".gradle",
}
CODE_EXTS = {
    "py", "js", "jsx", "ts", "tsx", "java", "go", "rb", "php", "cs", "cpp", "c",
    "h", "rs", "kt", "scala", "sh", "bash", "ps1", "yml", "yaml", "tf", "json",
    "xml", "html", "env", "cfg", "conf", "ini", "toml", "gradle", "properties",
    "dockerfile", "sql", "pl", "swift", "m",
}
# also scan these by exact filename (no extension)
CODE_NAMES = {"dockerfile", ".env", "makefile", ".npmrc", ".dockerignore"}

USER_AGENT = "CausalRed-CodeScanner/0.1"
_GH = re.compile(r"github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/tree/([\w./-]+))?/?$", re.I)


def _keep(name: str) -> bool:
    parts = name.replace("\\", "/").split("/")
    if any(p in SKIP_DIRS for p in parts):
        return False
    base = parts[-1].lower()
    if base in CODE_NAMES:
        return True
    ext = base.rsplit(".", 1)[-1] if "." in base else ""
    return ext in CODE_EXTS


def read_zip_bytes(data: bytes) -> dict[str, str]:
    """Return {relative_path: text} from a zip archive, bounded and filtered."""
    files: dict[str, str] = {}
    total = 0
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ValueError(f"not a valid zip archive: {exc}") from exc

    # strip the leading "repo-hash/" folder GitHub zipballs add
    infos = [i for i in zf.infolist() if not i.is_dir()]
    root = ""
    if infos:
        first = infos[0].filename.split("/", 1)
        if len(first) == 2 and all(i.filename.startswith(first[0] + "/") for i in infos):
            root = first[0] + "/"

    for info in infos:
        if len(files) >= MAX_FILES or total >= MAX_TOTAL_TEXT:
            break
        if info.file_size > MAX_FILE_BYTES:
            continue
        name = info.filename[len(root):] if root and info.filename.startswith(root) else info.filename
        if not name or not _keep(name):
            continue
        try:
            raw = zf.read(info)
        except Exception:  # noqa: BLE001
            continue
        if b"\x00" in raw[:4096]:  # binary — skip
            continue
        text = raw.decode("utf-8", "replace")
        files[name] = text
        total += len(raw)
    return files


def _parse_github(url: str) -> tuple[str, str, str | None]:
    m = _GH.search(url.strip())
    if not m:
        raise ValueError("not a recognizable GitHub repository URL")
    owner, repo, branch = m.group(1), m.group(2), m.group(3)
    return owner, repo, branch


async def from_github(url: str) -> tuple[str, dict[str, str]]:
    """Download a public GitHub repo zipball (size-capped) and return its files."""
    owner, repo, branch = _parse_github(url)
    branches = [branch] if branch else []
    branches += ["main", "master"]
    label = f"github.com/{owner}/{repo}"

    async with httpx.AsyncClient(
        follow_redirects=True, timeout=30.0, headers={"User-Agent": USER_AGENT}
    ) as client:
        last_err = "repository or default branch not found"
        for br in branches:
            zip_url = f"https://codeload.github.com/{owner}/{repo}/zip/refs/heads/{br}"
            try:
                async with client.stream("GET", zip_url) as resp:
                    if resp.status_code != 200:
                        last_err = f"HTTP {resp.status_code} for branch '{br}'"
                        continue
                    buf = bytearray()
                    async for chunk in resp.aiter_bytes():
                        buf.extend(chunk)
                        if len(buf) > MAX_ARCHIVE_BYTES:
                            raise ValueError(
                                f"repository exceeds {MAX_ARCHIVE_BYTES // (1024*1024)} MB cap")
                    return f"{label}@{br}", read_zip_bytes(bytes(buf))
            except ValueError:
                raise
            except Exception as exc:  # noqa: BLE001
                last_err = str(exc)
        raise ValueError(last_err)


def from_upload(filename: str, data: bytes) -> tuple[str, dict[str, str]]:
    """Handle an uploaded archive (.zip) or a single source file."""
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError(f"upload exceeds {MAX_ARCHIVE_BYTES // (1024*1024)} MB cap")
    if filename.lower().endswith(".zip") or data[:2] == b"PK":
        return filename, read_zip_bytes(data)
    # single file
    if b"\x00" in data[:4096]:
        raise ValueError("binary files are not supported")
    if not _keep(filename):
        raise ValueError(f"unsupported file type: {filename}")
    return filename, {filename: data.decode("utf-8", "replace")}
