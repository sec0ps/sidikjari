# =============================================================================
# Sidikjari - Python-Based Metadata Extraction Tool
# =============================================================================
#
# Author: Keith Pachulski
# Company: Red Cell Security, LLC
# Email: keith@redcellsecurity.org
# Website: www.redcellsecurity.org
#
# Copyright (c) 2026 Keith Pachulski. All rights reserved.
#
# License: This software is licensed under the MIT License.
#          You are free to use, modify, and distribute this software
#          in accordance with the terms of the license.
#
# Purpose: This module is part of the Sidikjari metadata extraction system, designed to
#          analyze documents and extract valuable metadata information.
#          It provides comprehensive metadata extraction, analysis, and reporting
#          capabilities for cybersecurity research and penetration testing.
#
# DISCLAIMER: This software is provided "as-is," without warranty of any kind,
#             express or implied, including but not limited to the warranties
#             of merchantability, fitness for a particular purpose, and non-infringement.
#             In no event shall the authors or copyright holders be liable for any claim,
#             damages, or other liability, whether in an action of contract, tort, or otherwise,
#             arising from, out of, or in connection with the software or the use or other dealings
#             in the software.
#
# =============================================================================

import os
import sys
import subprocess

# =============================================================================
# Virtual environment bootstrap
# -----------------------------------------------------------------------------
# Runs before any third-party import. If the interpreter is not inside a venv,
# creates ./.venv next to this script, installs requirements.txt into it, and
# re-executes the script with the venv interpreter. If already inside a venv
# (ours or one the operator activated), installs any missing requirements into
# it. A SHA-256 of requirements.txt is stored in the venv so an edited
# requirements file triggers a reinstall on the next run.
#
# Environment overrides:
#   SIDIKJARI_VENV=/path      use this venv location instead of ./.venv
#   SIDIKJARI_NO_VENV=1       never create/switch venvs; only verify deps
# =============================================================================

_BOOTSTRAP_FLAG = "SIDIKJARI_BOOTSTRAPPED"
_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_VENV_DIR = os.path.abspath(os.environ.get("SIDIKJARI_VENV", os.path.join(_SCRIPT_DIR, ".venv")))
_REQUIREMENTS = os.path.join(_SCRIPT_DIR, "requirements.txt")
_REQ_MARKER_NAME = ".sidikjari-requirements.sha256"


def _bootstrap_msg(msg):
    sys.stderr.write(f"[bootstrap] {msg}\n")
    sys.stderr.flush()


def _venv_python(venv_dir):
    if os.name == "nt":
        return os.path.join(venv_dir, "Scripts", "python.exe")
    return os.path.join(venv_dir, "bin", "python")


def _in_any_venv():
    return sys.prefix != getattr(sys, "base_prefix", sys.prefix) or hasattr(sys, "real_prefix")


def _requirements_hash():
    import hashlib
    with open(_REQUIREMENTS, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _required_distributions():
    """Return distribution names from requirements.txt (version specs, extras, markers stripped)."""
    import re as _re
    names = []
    with open(_REQUIREMENTS, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            match = _re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", line)
            if match:
                names.append(match.group(1))
    return names


def _missing_distributions():
    from importlib import metadata
    missing = []
    for name in _required_distributions():
        try:
            metadata.version(name)
        except metadata.PackageNotFoundError:
            missing.append(name)
    return missing


def _create_venv():
    import venv
    rebuild = os.path.isdir(_VENV_DIR)
    _bootstrap_msg(f"{'Rebuilding broken' if rebuild else 'Creating'} virtual environment at {_VENV_DIR}")
    try:
        venv.EnvBuilder(with_pip=True, clear=rebuild, upgrade_deps=False).create(_VENV_DIR)
    except Exception as exc:
        _bootstrap_msg(f"Virtual environment creation failed: {exc}")
        _bootstrap_msg(
            "On Debian/Ubuntu install the venv module first: "
            f"sudo apt install python3-venv  (or python{sys.version_info.major}.{sys.version_info.minor}-venv)"
        )
        sys.exit(1)


def _install_requirements(python_exe):
    _bootstrap_msg(f"Installing dependencies from {os.path.basename(_REQUIREMENTS)}")
    cmd = [python_exe, "-m", "pip", "install", "--disable-pip-version-check", "-q", "-r", _REQUIREMENTS]
    result = subprocess.run(cmd)
    if result.returncode != 0:
        _bootstrap_msg(f"pip install failed (exit {result.returncode}). Command: {' '.join(cmd)}")
        sys.exit(1)


# =============================================================================
# System dependency bootstrap
# -----------------------------------------------------------------------------
# Runs before the venv stage, stdlib only. Checks for:
#   exiftool       - required
#   venv/ensurepip - required when Sidikjari has to create its own venv
#   Chrome         - optional, only checked for --url scans (screenshots)
# Anything present is skipped silently. Anything missing is installed with the
# platform package manager (apt, dnf, yum, pacman, zypper, apk, brew, winget),
# using sudo when not running as root. Not run for --help / --version.
#
#   SIDIKJARI_NO_SYSDEPS=1    report missing system packages but never install
# =============================================================================

def _read_os_release():
    info = {}
    try:
        with open("/etc/os-release", "r", encoding="utf-8") as fh:
            for line in fh:
                if "=" in line:
                    key, value = line.rstrip("\n").split("=", 1)
                    info[key] = value.strip().strip('"')
    except OSError:
        pass
    return info


def _find_chrome_binary():
    """Locate Chrome/Chromium. SIDIKJARI_CHROME overrides discovery."""
    import shutil as _shutil
    override = os.environ.get("SIDIKJARI_CHROME")
    candidates = [override] if override else []
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"):
        found = _shutil.which(name)
        if found:
            candidates.append(found)
    candidates += [
        "/snap/bin/chromium",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        os.path.expandvars(r"%ProgramFiles%\Google\Chrome\Application\chrome.exe"),
        os.path.expandvars(r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"),
        os.path.expandvars(r"%LocalAppData%\Google\Chrome\Application\chrome.exe"),
    ]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _venv_module_usable():
    import importlib
    import importlib.util
    importlib.invalidate_caches()
    return importlib.util.find_spec("venv") is not None and importlib.util.find_spec("ensurepip") is not None


def _detect_package_manager():
    import shutil as _shutil
    if sys.platform == "darwin":
        return "brew" if _shutil.which("brew") else None
    if os.name == "nt":
        return "winget" if _shutil.which("winget") else None
    for manager in ("apt-get", "dnf", "yum", "pacman", "zypper", "apk"):
        if _shutil.which(manager):
            return manager
    return None


def _privileged(cmd):
    """Prefix sudo when needed. Returns None if elevation is impossible."""
    import shutil as _shutil
    if os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0:
        return cmd
    if not _shutil.which("sudo"):
        return None
    return ["sudo"] + ([] if sys.stdin.isatty() else ["-n"]) + cmd


def _run_install(cmd, privileged=True, env=None):
    full = _privileged(cmd) if privileged else cmd
    if full is None:
        _bootstrap_msg(f"Cannot install system packages: not root and sudo is unavailable. Run as root: {' '.join(cmd)}")
        return False
    _bootstrap_msg("Running: " + " ".join(full))
    try:
        return subprocess.run(full, env=env).returncode == 0
    except OSError as exc:
        _bootstrap_msg(f"Failed to run {full[0]}: {exc}")
        return False


_APT_UPDATED = False


def _apt_install(packages):
    global _APT_UPDATED
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    if not _APT_UPDATED:
        _run_install(["apt-get", "update", "-q"], env=env)
        _APT_UPDATED = True
    return _run_install(["apt-get", "install", "-y", "-q", "--no-install-recommends"] + packages, env=env)


def _install_chrome_apt(os_info):
    """Debian/Kali/Parrot: chromium from the distro repo. Ubuntu family on amd64: Google
    Chrome .deb (Ubuntu's chromium is a snap whose confinement breaks --screenshot paths)."""
    import platform
    import tempfile as _tempfile
    import urllib.request
    family = f"{os_info.get('ID', '')} {os_info.get('ID_LIKE', '')}".lower()
    if "ubuntu" not in family:
        return _apt_install(["chromium"])
    if platform.machine().lower() not in ("x86_64", "amd64"):
        return _apt_install(["chromium-browser"])
    url = "https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb"
    _bootstrap_msg(f"Downloading Google Chrome from {url}")
    with _tempfile.TemporaryDirectory(prefix="sidikjari-chrome-") as tmp:
        deb = os.path.join(tmp, "google-chrome-stable_current_amd64.deb")
        try:
            with urllib.request.urlopen(url, timeout=120) as resp, open(deb, "wb") as fh:
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    fh.write(chunk)
            os.chmod(tmp, 0o755)
            os.chmod(deb, 0o644)  # readable by apt's _apt sandbox user
        except OSError as exc:
            _bootstrap_msg(f"Chrome download failed: {exc}")
            return False
        return _apt_install([deb])


def _install_system_packages(manager, missing, os_info):
    """Install each missing component; returns the list still missing afterwards."""
    py_venv_pkg = f"python{sys.version_info.major}.{sys.version_info.minor}-venv"
    packages = {
        "apt-get": {"exiftool": ["libimage-exiftool-perl"]},
        "dnf": {"exiftool": ["perl-Image-ExifTool"], "chrome": ["chromium"]},
        "yum": {"exiftool": ["perl-Image-ExifTool"], "chrome": ["chromium"]},
        "pacman": {"exiftool": ["perl-image-exiftool"], "chrome": ["chromium"]},
        "zypper": {"exiftool": ["exiftool"], "chrome": ["chromium"], "venv": ["python3-venv"]},
        "apk": {"exiftool": ["exiftool"], "chrome": ["chromium"]},
        "brew": {"exiftool": ["exiftool"]},
        "winget": {"exiftool": ["OliverBetz.ExifTool"], "chrome": ["Google.Chrome"]},
    }.get(manager, {})

    for component in missing:
        if manager == "apt-get" and component == "venv":
            if not _apt_install([py_venv_pkg]):
                _apt_install(["python3-venv"])
            continue
        if manager == "apt-get" and component == "chrome":
            _install_chrome_apt(os_info)
            continue
        if manager == "brew" and component == "chrome":
            _run_install(["brew", "install", "--cask", "google-chrome"], privileged=False)
            continue
        pkgs = packages.get(component)
        if not pkgs:
            _bootstrap_msg(f"No automatic install for '{component}' with {manager}; install it manually")
            continue
        if manager == "apt-get":
            _apt_install(pkgs)
        elif manager in ("dnf", "yum"):
            _run_install([manager, "install", "-y"] + pkgs)
        elif manager == "pacman":
            _run_install(["pacman", "-S", "--noconfirm", "--needed"] + pkgs)
        elif manager == "zypper":
            _run_install(["zypper", "--non-interactive", "install"] + pkgs)
        elif manager == "apk":
            _run_install(["apk", "add", "--no-cache"] + pkgs)
        elif manager == "brew":
            _run_install(["brew", "install"] + pkgs, privileged=False)
        elif manager == "winget":
            for pkg in pkgs:
                _run_install(["winget", "install", "-e", "--id", pkg, "--silent",
                              "--accept-package-agreements", "--accept-source-agreements"], privileged=False)
    return _missing_system_components(want_chrome="chrome" in missing, want_venv="venv" in missing)


def _missing_system_components(want_chrome, want_venv):
    import shutil as _shutil
    missing = []
    if not _shutil.which("exiftool"):
        missing.append("exiftool")
    if want_venv and not _venv_module_usable():
        missing.append("venv")
    if want_chrome and not _find_chrome_binary():
        missing.append("chrome")
    return missing


def _ensure_system_dependencies(argv):
    if any(arg in ("-h", "--help", "--version") for arg in argv):
        return
    wants_url = any(arg in ("-u", "--url", "--web") or arg.startswith("--url=") or (arg.startswith("-u") and len(arg) > 2)
                    for arg in argv)
    opted_out_venv = os.environ.get("SIDIKJARI_NO_VENV", "").strip().lower() in ("1", "true", "yes")
    needs_venv_module = not (_in_any_venv() or opted_out_venv or os.path.isfile(_venv_python(_VENV_DIR)))

    missing = _missing_system_components(want_chrome=wants_url, want_venv=needs_venv_module)
    if not missing:
        return

    labels = {"exiftool": "ExifTool", "venv": "Python venv module", "chrome": "Chrome/Chromium (screenshots)"}
    _bootstrap_msg("Missing system dependencies: " + ", ".join(labels[m] for m in missing))

    if os.environ.get("SIDIKJARI_NO_SYSDEPS", "").strip().lower() in ("1", "true", "yes"):
        _bootstrap_msg("SIDIKJARI_NO_SYSDEPS is set; not installing")
    else:
        manager = _detect_package_manager()
        if manager is None:
            _bootstrap_msg("No supported package manager found; install the missing dependencies manually")
        else:
            missing = _install_system_packages(manager, missing, _read_os_release())

    if "chrome" in missing:
        _bootstrap_msg("Chrome/Chromium still unavailable; continuing without screenshots")
        missing.remove("chrome")
    if missing:
        _bootstrap_msg("Still missing: " + ", ".join(labels[m] for m in missing) + ". Install them and re-run.")
        sys.exit(1)


def _ensure_environment():
    # System packages first: creating the venv itself may depend on them.
    # Skipped after the re-exec into the venv - the parent process already checked.
    if not os.environ.get(_BOOTSTRAP_FLAG):
        _ensure_system_dependencies(sys.argv[1:])

    if not os.path.isfile(_REQUIREMENTS):
        _bootstrap_msg(f"requirements.txt not found at {_REQUIREMENTS}; skipping dependency bootstrap")
        return

    opted_out = os.environ.get("SIDIKJARI_NO_VENV", "").strip().lower() in ("1", "true", "yes")

    # Stage 1: get into a venv (re-exec), unless already in one or opted out.
    if not _in_any_venv() and not opted_out:
        if os.environ.get(_BOOTSTRAP_FLAG):
            _bootstrap_msg("Re-exec into the virtual environment did not take effect; aborting to avoid a loop.")
            sys.exit(1)
        venv_python = _venv_python(_VENV_DIR)
        if not os.path.isfile(venv_python):
            _create_venv()
        env = dict(os.environ, **{_BOOTSTRAP_FLAG: "1"})
        script = os.path.abspath(sys.argv[0])
        args = [venv_python, script] + sys.argv[1:]
        if os.name == "nt":
            # os.execv on Windows spawns a detached child; run and propagate the exit code instead.
            sys.exit(subprocess.call(args, env=env))
        os.execve(venv_python, args, env)

    # Stage 2: running in the final interpreter. Make sure requirements are present.
    missing = _missing_distributions()

    if opted_out and not _in_any_venv():
        if missing:
            _bootstrap_msg(f"SIDIKJARI_NO_VENV is set and these packages are missing: {', '.join(missing)}")
            _bootstrap_msg(f"Install them yourself: {sys.executable} -m pip install -r {_REQUIREMENTS}")
            sys.exit(1)
        return

    marker = os.path.join(sys.prefix, _REQ_MARKER_NAME)
    current_hash = _requirements_hash()
    try:
        with open(marker, "r", encoding="utf-8") as fh:
            stored_hash = fh.read().strip()
    except OSError:
        stored_hash = None

    if missing or stored_hash != current_hash:
        if missing:
            _bootstrap_msg(f"Missing packages: {', '.join(missing)}")
        elif stored_hash:
            _bootstrap_msg("requirements.txt changed since last install")
        _install_requirements(sys.executable)
        still_missing = _missing_distributions()
        if still_missing:
            _bootstrap_msg(f"Still missing after install: {', '.join(still_missing)}")
            sys.exit(1)
        try:
            with open(marker, "w", encoding="utf-8") as fh:
                fh.write(current_hash + "\n")
        except OSError as exc:
            _bootstrap_msg(f"Could not write requirements marker ({exc}); will re-verify next run")


if __name__ == "__main__":
    if sys.version_info < (3, 9):
        sys.stderr.write("Sidikjari requires Python 3.9 or newer\n")
        sys.exit(1)
    _ensure_environment()

import argparse
import concurrent.futures
import hashlib
import html
import ipaddress
import json
import logging
import re
import shutil
import socket
import ssl
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin, urldefrag, unquote, quote

import requests
import urllib3
from bs4 import BeautifulSoup
from colorama import Fore, Style, init
from rich.console import Console

# Metadata extraction libraries
from pypdf import PdfReader

# Format extractors and the file-type registry (extractors.py, next to this script)
sys.path.insert(0, _SCRIPT_DIR)
from extractors import (ExtractorsMixin, FILE_TYPES, GLOBAL_FINDINGS, FINDING_LABELS,  # noqa: E402
                        file_type_categories, resolve_file_types)

# Network tools
import dns.exception
import dns.resolver
import whois
from ipwhois import IPWhois

init()

logger = logging.getLogger("Sidikjari")
console = Console()

VERSION_FILE = os.path.join(_SCRIPT_DIR, "version.txt")
ASSETS_DIR = os.path.join(_SCRIPT_DIR, "assets")

DEFAULT_MAX_FILE_MB = 100
MAX_PAGE_BYTES = 10 * 1024 * 1024
MAX_PDF_TEXT_PAGES = 300
MAX_ZIP_MEMBER_BYTES = 50 * 1024 * 1024
MAX_TEXT_SCAN_CHARS = 20 * 1024 * 1024
EXIFTOOL_BATCH_SIZE = 100


def get_version():
    try:
        with open(VERSION_FILE, "r", encoding="utf-8") as fh:
            return fh.read().strip() or "unknown"
    except OSError:
        return "unknown"


LOG_FORMAT = '%(asctime)s - %(levelname)s - %(message)s'
_ANSI_RE = re.compile(r'\x1b\[[0-9;]*m')


class PlainFormatter(logging.Formatter):
    """Strips terminal colour codes (log files, web interface)."""
    def format(self, record):
        return _ANSI_RE.sub('', super().format(record))


def setup_console_logging(verbose=False):
    """Console logging for the process. Each run adds its own file handler (see Sidikjari.__init__)."""
    root = logging.getLogger()
    for handler in root.handlers[:]:
        root.removeHandler(handler)
        handler.close()
    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(logging.Formatter(LOG_FORMAT))
    root.addHandler(stream_handler)
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    for noisy in ("urllib3", "ipwhois", "whois", "PIL", "charset_normalizer"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    logging.getLogger("pypdf").setLevel(logging.ERROR)  # malformed-PDF chatter


# -----------------------------------------------------------------------------
# Client / run folders:  <output>/<client>/<YYYYmmdd-HHMMSS>_<target>/
# -----------------------------------------------------------------------------

DEFAULT_OUTPUT_DIR = os.environ.get("SIDIKJARI_OUTPUT") or os.path.join(_SCRIPT_DIR, "output")
RUN_META_FILE = "run.json"
_SAFE_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$')


def client_slug(name):
    """Folder name for a client identifier. Raises ValueError if nothing usable remains."""
    slug = re.sub(r'[^A-Za-z0-9._-]+', '_', (name or '').strip()).strip('._-')[:64]
    if not slug or not _SAFE_NAME_RE.match(slug):
        raise ValueError("client name must contain letters or digits")
    return slug


def is_safe_name(name):
    return bool(name) and bool(_SAFE_NAME_RE.match(name)) and '..' not in name


def create_run_dir(base_dir, client, target_label):
    """Create and return (client_slug, run_name, run_path) for a new run."""
    slug = client_slug(client)
    label = re.sub(r'[^A-Za-z0-9._-]+', '_', target_label or 'run').strip('._-')[:60] or 'run'
    stamp = datetime.now().strftime('%Y%m%d-%H%M%S')
    client_dir = os.path.join(os.path.abspath(base_dir), slug)
    os.makedirs(client_dir, exist_ok=True)
    for n in range(100):
        run_name = f"{stamp}_{label}" + (f"_{n}" if n else "")
        run_path = os.path.join(client_dir, run_name)
        try:
            os.makedirs(run_path)
            return slug, run_name, run_path
        except FileExistsError:
            continue
    raise RuntimeError("could not allocate a run directory")


def describe_file_types(selected):
    """Compact description of a type selection for run.json: 'all', or full categories
    plus any individually selected extensions."""
    selected = set(selected)
    if selected == set(FILE_TYPES):
        return "all"
    parts = []
    for category in file_type_categories():
        exts = set(category['extensions'])
        chosen = exts & selected
        if chosen == exts:
            parts.append(category['key'])
        elif len(chosen) > len(exts) / 2:
            parts.append(f"{category['key']} except {','.join(sorted(exts - chosen))}")
        else:
            parts.extend(sorted(chosen))
    return parts


def target_label_for(url=None, local_dir=None):
    if url:
        parsed = urlparse(url if '://' in url else f'https://{url}')
        return (parsed.hostname or 'target') + (f"_{parsed.port}" if parsed.port else "")
    return "local_" + os.path.basename(os.path.normpath(local_dir or 'files'))


def read_run_meta(run_path):
    try:
        with open(os.path.join(run_path, RUN_META_FILE), "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


class ScanCancelled(Exception):
    pass


# -----------------------------------------------------------------------------
# Output-safety helpers. Everything written into the HTML report goes through
# one of these: values come from documents, web pages and WHOIS records that
# the target controls.
# -----------------------------------------------------------------------------

def esc(value):
    """HTML-escape a value for element content or a quoted attribute."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    return html.escape(str(value), quote=True)


def safe_href(url):
    """Escape a link target, allowing only http(s) and scheme-less relative URLs."""
    if url is None:
        return "#"
    url = str(url).strip()
    try:
        scheme = urlparse(url).scheme.lower()
    except ValueError:
        return "#"
    if scheme and scheme not in ("http", "https"):
        return "#"
    return esc(url)


def rel_url(path, start):
    """Relative, URL-quoted, forward-slash path from the report directory to a file."""
    rel = os.path.relpath(path, start).replace(os.sep, "/")
    return esc(quote(rel))


def json_for_script(obj):
    """JSON that is safe to embed inside an inline <script> element."""
    data = json.dumps(obj, default=str, ensure_ascii=False)
    return (data.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
                .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def read_asset(*parts):
    """Read a bundled asset as text; returns '' if missing."""
    path = os.path.join(ASSETS_DIR, *parts)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        logger.warning(f"Report asset missing: {path}")
        return ""


def asset_data_uri(*parts, mime="image/png"):
    import base64
    path = os.path.join(ASSETS_DIR, *parts)
    try:
        with open(path, "rb") as fh:
            return f"data:{mime};base64," + base64.b64encode(fh.read()).decode("ascii")
    except OSError:
        return ""


def sanitize_filename(name, max_len=100):
    name = re.sub(r'[^\w.\-]+', '_', name, flags=re.UNICODE).strip('._') or "file"
    if len(name) > max_len:
        stem, ext = os.path.splitext(name)
        name = stem[:max_len - len(ext)] + ext
    return name


# -----------------------------------------------------------------------------
# Networking helpers
# -----------------------------------------------------------------------------

class RateLimiter:
    """Enforces a minimum interval between requests across all worker threads."""

    def __init__(self, min_interval):
        self.min_interval = max(0.0, float(min_interval or 0.0))
        self._lock = threading.Lock()
        self._next_slot = 0.0

    def wait(self):
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next_slot)
            self._next_slot = slot + self.min_interval
        delay = slot - time.monotonic()
        if delay > 0:
            time.sleep(delay)


_RESOLVER = None
_RESOLVER_LOCK = threading.Lock()


def dns_resolve(domain, record_type, lifetime=3.0):
    """Resolve a DNS record with a bounded timeout."""
    global _RESOLVER
    with _RESOLVER_LOCK:
        if _RESOLVER is None:
            _RESOLVER = dns.resolver.Resolver()
            _RESOLVER.timeout = lifetime
            _RESOLVER.lifetime = lifetime
    return _RESOLVER.resolve(domain, record_type, lifetime=lifetime)


# -----------------------------------------------------------------------------
# Domain plausibility filtering for free-text extraction
# -----------------------------------------------------------------------------

# Multi-letter TLDs accepted from free text. Two-letter ccTLDs are accepted
# unless they collide with common file extensions (below). Domains found in
# URLs or email addresses bypass this list.
_KNOWN_TLDS = {
    'com', 'net', 'org', 'edu', 'gov', 'mil', 'int', 'info', 'biz', 'name', 'pro', 'aero', 'coop',
    'museum', 'mobi', 'asia', 'jobs', 'tel', 'travel', 'app', 'dev', 'cloud', 'tech', 'online',
    'site', 'xyz', 'top', 'club', 'shop', 'store', 'blog', 'news', 'live', 'life', 'world',
    'today', 'company', 'global', 'group', 'email', 'network', 'systems', 'solutions', 'services',
    'agency', 'digital', 'media', 'studio', 'design', 'software', 'website', 'space',
    'link', 'zone', 'center', 'consulting', 'partners', 'finance', 'financial', 'bank',
    'insurance', 'capital', 'health', 'care', 'law', 'legal', 'energy', 'security', 'ventures',
    'academy', 'school', 'university', 'college', 'industries', 'international', 'solar',
    'works', 'technology', 'support', 'gmbh', 'ltd', 'llc', 'inc', 'army', 'navy',
    # Internal / pseudo TLDs - high-value findings in document metadata
    'local', 'corp', 'internal', 'intranet', 'lan', 'home', 'localdomain', 'priv', 'private',
    'domain', 'ad', 'test', 'example', 'int', 'office', 'site', 'loc', 'dmz', 'prod', 'stage',
}

_FILE_EXT_LIKE_TLDS = {
    'py', 'md', 'sh', 'pl', 'rs', 'so', 'ps', 'cs', 'ts', 'go', 'rb', 'db', 'gz', 'xz', 'bz',
    'vb', 'fs', 'ml', 'hs', 'pm', 'mk', 'js', 'tf', 'sc', 'mo', 'po', 'ui', 'cf', 'gs', 'mf', 'cs', 'rc',
    'md', 'ps', 'nl', 'ms', 'ad',
}

_DOMAIN_RE = re.compile(
    r'(?<![\w@.\-])((?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})(?![\w\-])'
)
_EMAIL_RE = re.compile(r'[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}')
_URL_RE = re.compile(r'https?://[^\s<>"\'()\[\]{}]+', re.IGNORECASE)
# Directory components may contain spaces; the final component stops at whitespace
_WIN_PATH_RE = re.compile(r'(?<![A-Za-z])[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n\s]*')
_UNC_PATH_RE = re.compile(r'\\\\[A-Za-z0-9._$\-]+(?:\\[^\\/:*?"<>|\r\n]+)*\\[^\\/:*?"<>|\r\n\s]+')
_UNIX_HOME_RE = re.compile(r'(?:/home|/Users)/([A-Za-z0-9._\-]{2,32})/')
# Dotted quads that are really version numbers ("LibreOffice/24.2.7.2", "v1.0.0.3", "1.2.3.4.5")
_IPV4_RE = re.compile(r'(?<![\w./$-])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\w.]*\d)(?!\.\d)')
_VERSION_CONTEXT_RE = re.compile(r'\b(?:version|ver|build|release|rev|v)\s*[:=]?\s*$', re.IGNORECASE)


# Schema/namespace hosts that appear in nearly every XMP, OOXML, SVG and ODF file
_NOISE_DOMAINS = (
    'w3.org', 'purl.org', 'ns.adobe.com', 'adobe.com', 'openxmlformats.org', 'schemas.microsoft.com',
    'schemas.openxmlformats.org', 'microsoft.com/office', 'iptc.org', 'cipa.jp', 'oasis-open.org',
    'xmlsoap.org', 'inkscape.org', 'sodipodi.sourceforge.net', 'creativecommons.org', 'apple.com/dtds',
    'openoffice.org', 'libreoffice.org', 'ns.useplus.org', 'aiim.org', 'npes.org', 'idpf.org',
    'topografix.com', 'opengis.net', 'google.com/kml', 'earth.google.com', 'xmlns.com', 'schemas.android.com',
    'java.sun.com', 'xmlns.jcp.org', 'maven.apache.org', 'json-schema.org', 'schema.org',
)


def is_noise_domain(domain):
    domain = (domain or '').lower()
    return any(domain == d or domain.endswith('.' + d) for d in _NOISE_DOMAINS if '/' not in d)


def is_noise_url(url):
    lowered = url.lower().split('://', 1)[-1]
    return any(lowered.startswith(d) or lowered.startswith('www.' + d) for d in _NOISE_DOMAINS) or \
        is_noise_domain(urlparse(url).hostname or '')


def plausible_domain(candidate, strong=False):
    """Return a normalized domain if candidate looks like a real hostname, else None."""
    if not candidate:
        return None
    domain = candidate.strip().strip('.').lower()
    if not domain or len(domain) > 253 or '.' not in domain:
        return None
    labels = domain.split('.')
    if any(not label or len(label) > 63 for label in labels):
        return None
    tld = labels[-1]
    if not tld.isalpha():
        return None
    if strong:
        return domain
    original_tld = candidate.strip().strip('.').split('.')[-1]
    # "word.The" / "end.In" - sentence boundaries with the space lost in extraction
    if original_tld[:1].isupper() and original_tld[1:].islower():
        return None
    if tld in _FILE_EXT_LIKE_TLDS:
        return None
    if len(tld) == 2 or tld in _KNOWN_TLDS:
        return domain
    return None


def parse_gps_coordinate(value, ref=None):
    """Parse exiftool GPS output (decimal, 'N.NNN W', or DMS) to a signed float."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        text = ""
    else:
        text = str(value).strip()
        nums = re.findall(r'[-+]?\d+(?:\.\d+)?', text)
        if not nums:
            return None
        if 'deg' in text or len(nums) >= 2:
            parts = [float(n) for n in nums[:3]] + [0.0] * (3 - len(nums[:3]))
            sign = -1 if parts[0] < 0 else 1
            number = sign * (abs(parts[0]) + parts[1] / 60.0 + parts[2] / 3600.0)
        else:
            number = float(nums[0])
    hemisphere = (text[-1:] if text and text[-1:].upper() in "NSEW" else "") or (str(ref or "")[:1])
    if hemisphere.upper() in ("S", "W") and number > 0:
        number = -number
    return number


# -----------------------------------------------------------------------------
# Headless Chrome over the DevTools protocol (stdlib only)
# -----------------------------------------------------------------------------
# Chrome is driven through --remote-debugging-pipe: commands go in on fd 3 and
# responses come back on fd 4 as NUL-terminated JSON. No WebDriver, no Python
# browser package, and no debugging port is opened on the network. Driving the
# page directly (instead of Chrome's --screenshot switch) means a page that
# never finishes loading - long-polling, analytics beacons, cookie-detection
# redirect loops - is still captured once the load deadline passes, rather
# than the whole capture failing or being killed.

class CDPError(Exception):
    pass


class ChromeSession:
    """One headless Chrome process; each capture() runs in a fresh tab."""

    def __init__(self, chrome, user_agent, log, ignore_cert_errors=True, should_stop=None):
        self.should_stop = should_stop or (lambda: False)
        self.chrome = chrome
        self.user_agent = user_agent
        self.log = log
        self.ignore_cert_errors = ignore_cert_errors
        self.proc = None
        self._buffer = b""
        self._next_id = 0
        self._events = []
        self._profile = None
        self._stderr = None

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.close()

    def start(self):
        self._profile = tempfile.mkdtemp(prefix="sidikjari-chrome-")
        self._stderr = tempfile.TemporaryFile()
        cmd_read, self._cmd_write = os.pipe()     # Chrome reads commands on fd 3
        self._resp_read, resp_write = os.pipe()   # Chrome writes responses on fd 4
        args = [
            self.chrome, "--headless=new", "--remote-debugging-pipe",
            "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--hide-scrollbars",
            "--mute-audio", "--no-first-run", "--no-default-browser-check", "--disable-extensions",
            "--disable-background-networking", "--disable-sync", "--disable-features=Translate",
            "--metrics-recording-only", f"--user-data-dir={self._profile}", "about:blank",
        ]
        if self.ignore_cert_errors:
            args.insert(-1, "--ignore-certificate-errors")
        # A tiny Python trampoline moves our pipe ends onto fds 3/4 and execs Chrome
        # (a POSIX shell cannot redirect fds above 9, which a long-running process
        # such as the web interface easily has). Both ends are first lifted above 10
        # so remapping one can never clobber the other. Wrapper scripts that distros
        # ship as google-chrome/chromium inherit fds 3/4 unchanged.
        trampoline = ("import os,sys,fcntl\n"
                      "r=fcntl.fcntl(int(sys.argv[1]),fcntl.F_DUPFD,10)\n"
                      "w=fcntl.fcntl(int(sys.argv[2]),fcntl.F_DUPFD,10)\n"
                      "os.dup2(r,3);os.dup2(w,4);os.close(r);os.close(w)\n"
                      "os.execv(sys.argv[3],sys.argv[3:])\n")
        launcher = [sys.executable, "-I", "-S", "-c", trampoline, str(cmd_read), str(resp_write)] + args
        try:
            self.proc = subprocess.Popen(launcher, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                         stderr=self._stderr, pass_fds=(cmd_read, resp_write))
        finally:
            os.close(cmd_read)
            os.close(resp_write)
        self.send("Target.getTargets", timeout=20)

    def close(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.send("Browser.close", timeout=5)
            except Exception:
                pass
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        for fd in (getattr(self, "_cmd_write", None), getattr(self, "_resp_read", None)):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        self._cmd_write = self._resp_read = None
        if self._stderr:
            self._stderr.close()
        if self._profile:
            shutil.rmtree(self._profile, ignore_errors=True)

    def stderr_tail(self, limit=600):
        try:
            self._stderr.seek(0)
            return self._stderr.read().decode("utf-8", errors="replace").strip()[-limit:]
        except Exception:
            return ""

    # -- protocol --

    def _read_message(self, deadline):
        import select
        while b"\0" not in self._buffer:
            if self.should_stop():
                raise ScanCancelled()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("DevTools response timed out")
            ready, _, _ = select.select([self._resp_read], [], [], min(remaining, 1.0))
            if ready:
                chunk = os.read(self._resp_read, 1 << 20)
                if not chunk:
                    raise CDPError("Chrome exited: " + (self.stderr_tail() or "no output"))
                self._buffer += chunk
            elif self.proc.poll() is not None:
                raise CDPError("Chrome exited: " + (self.stderr_tail() or "no output"))
        message, _, self._buffer = self._buffer.partition(b"\0")
        return json.loads(message.decode("utf-8"))

    def send(self, method, params=None, session_id=None, timeout=30):
        self._next_id += 1
        msg_id = self._next_id
        payload = {"id": msg_id, "method": method, "params": params or {}}
        if session_id:
            payload["sessionId"] = session_id
        data = json.dumps(payload).encode("utf-8") + b"\0"
        while data:
            written = os.write(self._cmd_write, data)
            data = data[written:]
        deadline = time.monotonic() + timeout
        while True:
            message = self._read_message(deadline)
            if message.get("id") == msg_id:
                if "error" in message:
                    raise CDPError(f"{method}: {message['error'].get('message')}")
                return message.get("result", {})
            self._handle_event(message)

    def _handle_event(self, message):
        method = message.get("method")
        if not method:
            return
        if method == "Page.javascriptDialogOpening":
            # alert()/confirm() blocks the page; dismiss it so the capture can proceed
            try:
                self.send("Page.handleJavaScriptDialog", {"accept": True},
                          session_id=message.get("sessionId"), timeout=5)
            except Exception:
                pass
            return
        self._events.append(message)

    def _wait_event(self, method, session_id, timeout):
        deadline = time.monotonic() + timeout
        while True:
            for i, event in enumerate(self._events):
                if event.get("method") == method and event.get("sessionId") == session_id:
                    del self._events[i]
                    return True
            try:
                self._handle_event(self._read_message(deadline))
            except TimeoutError:
                return False

    def _pump(self, seconds):
        deadline = time.monotonic() + seconds
        try:
            while True:
                self._handle_event(self._read_message(deadline))
        except TimeoutError:
            pass

    def capture(self, url, output_path, width=1920, height=1080, full_page=False,
                load_timeout=20, settle=2.0, max_height=12000):
        """Navigate a new tab to url and save a PNG. Returns (path or None, note)."""
        import base64
        target_id = self.send("Target.createTarget", {"url": "about:blank"})["targetId"]
        session_id = self.send("Target.attachToTarget", {"targetId": target_id, "flatten": True})["sessionId"]
        note = ""
        try:
            self.send("Page.enable", session_id=session_id)
            if self.ignore_cert_errors:
                self.send("Security.setIgnoreCertificateErrors", {"ignore": True}, session_id=session_id)
            self.send("Emulation.setUserAgentOverride", {"userAgent": self.user_agent}, session_id=session_id)
            self.send("Emulation.setDeviceMetricsOverride",
                      {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": False},
                      session_id=session_id)
            self._events.clear()
            try:
                nav = self.send("Page.navigate", {"url": url}, session_id=session_id, timeout=load_timeout)
                if nav.get("errorText"):
                    return None, f"navigation failed: {nav['errorText']}"
                loaded = self._wait_event("Page.loadEventFired", session_id, load_timeout)
            except TimeoutError:
                loaded = False
            if not loaded:
                note = f"page still loading after {load_timeout}s; captured what had rendered"
            self._pump(settle)

            params = {"format": "png"}
            if full_page:
                metrics = self.send("Page.getLayoutMetrics", session_id=session_id)
                content = metrics.get("cssContentSize") or metrics.get("contentSize") or {}
                page_height = int(min(max(content.get("height", height), height), max_height))
                params.update({"captureBeyondViewport": True,
                               "clip": {"x": 0, "y": 0, "width": width, "height": page_height, "scale": 1}})
            shot = self.send("Page.captureScreenshot", params, session_id=session_id, timeout=60)
            data = base64.b64decode(shot.get("data", ""))
            if not data:
                return None, "Chrome returned an empty screenshot"
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            with open(output_path, "wb") as fh:
                fh.write(data)
            return output_path, note
        finally:
            try:
                self.send("Target.closeTarget", {"targetId": target_id}, timeout=10)
            except Exception:
                pass


class Sidikjari(ExtractorsMixin):
    _parse_gps = staticmethod(parse_gps_coordinate)
    _sanitize_filename = staticmethod(sanitize_filename)

    # Web assets never worth requesting while crawling (not pages, no useful metadata)
    SKIP_CRAWL_EXTENSIONS = {
        'css', 'js', 'mjs', 'cjs', 'woff', 'woff2', 'ttf', 'otf', 'eot', 'ico', 'cur', 'htc', 'less', 'scss',
    }

    USER_AGENTS = {
        "default": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "chrome": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "firefox": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
        "safari": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
        "edge": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
        "mobile": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    }

    def __init__(self, target_url=None, output_dir="output", depth=2, threads=10, time_delay=0.0,
                 user_agent="default", verify_tls=False, max_file_mb=DEFAULT_MAX_FILE_MB,
                 timeout=15, client=None, screenshot_timeout=20, map_tiles=True, file_types=None,
                 make_report=True, screenshots=True):
        if target_url and not target_url.startswith(('http://', 'https://')):
            target_url = f'https://{target_url}'

        self.document_metadata = {}  # Stores detailed metadata per document
        self.document_content = {}   # Stores sample content from each document

        self.target_url = target_url
        self.input_dir = getattr(self, "input_dir", None)
        self.output_dir = output_dir
        self.depth = max(0, int(depth))
        self.threads = max(1, int(threads))
        self.time_delay = max(0.0, float(time_delay))
        self.user_agent = self._get_user_agent(user_agent)
        self.verify_tls = bool(verify_tls)
        self.max_file_bytes = int(max_file_mb * 1024 * 1024)
        self.timeout = timeout
        self.screenshot_timeout = max(5, int(screenshot_timeout))
        self.client = client
        self.use_filesystem_dates = False  # only meaningful for local files
        self.cancel_event = threading.Event()
        self.landing_screenshot = None
        self.run_meta = {}

        self.visited_urls = set()
        self.document_urls = set()
        self.file_paths = set()
        self.source_urls = {}         # local file path -> URL it was downloaded from
        self.server_last_modified = {}  # local file path -> Last-Modified header
        self.form_data = []
        self._pending_form_pages = {}  # url -> list of sensitive form descriptors

        # Metadata storage
        self.users = set()
        self.emails = set()
        self.software = set()
        self.internal_domains = set()
        self.ip_addresses = set()
        self.ip_info = {}  # Store detailed IP information
        self.paths = set()
        self.domain_data = {}

        self._lock = threading.RLock()
        self._thread_local = threading.local()
        self._rate_limiter = RateLimiter(self.time_delay)
        self._allowed_hosts = set()
        self.map_tiles = bool(map_tiles)
        self.make_report = bool(make_report)
        self.screenshots = bool(screenshots)

        if not self.verify_tls:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        self.exiftool_path = shutil.which('exiftool') or "exiftool"

        # File extensions to analyze (all registered types unless a selection was given)
        selected = set(file_types) if file_types else resolve_file_types()
        unknown = selected - set(FILE_TYPES)
        if unknown:
            raise ValueError(f"unknown file types: {', '.join(sorted(unknown))}")
        self.selected_file_types = selected
        self.interesting_extensions = {ext: getattr(self, FILE_TYPES[ext][0]) for ext in selected}
        self._init_extractor_state()

        os.makedirs(self.output_dir, exist_ok=True)

        # Per-run logger: its own file in the run folder, propagating to the console.
        # Concurrent runs (web interface) therefore never mix their log files.
        self.log = logging.getLogger(f"Sidikjari.run.{os.path.basename(os.path.abspath(self.output_dir))}.{id(self):x}")
        self.log.setLevel(logging.getLogger().getEffectiveLevel())  # honour --verbose
        self._log_file_handler = logging.FileHandler(os.path.join(self.output_dir, "Sidikjari.log"), encoding="utf-8")
        self._log_file_handler.setFormatter(PlainFormatter(LOG_FORMAT))
        self._log_file_handler.setLevel(logging.INFO)
        self.log.addHandler(self._log_file_handler)

    def _get_user_agent(self, user_agent_type):
        """Select a user agent based on the specified type"""
        if user_agent_type == "random":
            import random
            return random.choice(list(self.USER_AGENTS.values()))
        return self.USER_AGENTS.get(user_agent_type, self.USER_AGENTS["default"])

    # ------------------------------------------------------------------
    # HTTP
    # ------------------------------------------------------------------

    def _session(self):
        session = getattr(self._thread_local, "session", None)
        if session is None:
            session = requests.Session()
            session.headers['User-Agent'] = self.user_agent
            session.verify = self.verify_tls
            adapter = requests.adapters.HTTPAdapter(pool_connections=4, pool_maxsize=4, max_retries=1)
            session.mount('http://', adapter)
            session.mount('https://', adapter)
            self._thread_local.session = session
        return session

    def _http_get(self, url, timeout=None):
        self._rate_limiter.wait()
        # verify is passed per request: a session-level verify=False is silently overridden
        # by REQUESTS_CA_BUNDLE / CURL_CA_BUNDLE when those are set in the environment.
        return self._session().get(url, timeout=timeout or self.timeout, stream=True,
                                   allow_redirects=True, verify=self.verify_tls)

    @staticmethod
    def _read_capped(response, limit):
        """Read a streamed body up to limit bytes; None if it is larger."""
        length = response.headers.get('Content-Length')
        if length and length.isdigit() and int(length) > limit:
            return None
        chunks, total = [], 0
        for chunk in response.iter_content(65536):
            total += len(chunk)
            if total > limit:
                return None
            chunks.append(chunk)
        return b"".join(chunks)

    # ------------------------------------------------------------------
    # Crawling
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_url(url, base=None):
        """Absolute, fragment-free, lower-cased scheme/host URL, or None if not http(s)."""
        try:
            if base:
                url = urljoin(base, url.strip())
            url, _ = urldefrag(url.strip())
            parts = urlparse(url)
            if parts.scheme.lower() not in ('http', 'https') or not parts.hostname:
                return None
            host = parts.hostname.lower()
            if ':' in host:
                host = f'[{host}]'
            port = parts.port
            scheme = parts.scheme.lower()
            if port and not ((scheme == 'http' and port == 80) or (scheme == 'https' and port == 443)):
                host = f'{host}:{port}'
            return parts._replace(scheme=scheme, netloc=host, path=parts.path or '/', params='').geturl()
        except ValueError:
            return None

    @staticmethod
    def _site_key(url):
        host = (urlparse(url).hostname or '').lower()
        return host[4:] if host.startswith('www.') else host

    def _same_site(self, url):
        return self._site_key(url) in self._allowed_hosts

    @staticmethod
    def _url_extension(url):
        return os.path.splitext(urlparse(url).path)[1].lower().lstrip('.')

    def crawl_website(self):
        """Crawls the target website breadth-first to find documents and forms."""
        seed = self._normalize_url(self.target_url)
        if not seed:
            self.log.error(f"Invalid target URL: {self.target_url}")
            return
        self.target_url = seed
        self._allowed_hosts = {self._site_key(seed)}
        self._start_download_pool()

        self.log.info(f"{Fore.GREEN}Starting crawl of {self.target_url} (depth {self.depth}, {self.threads} threads){Style.RESET_ALL}")

        frontier = [seed]
        current_depth = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            while frontier and current_depth <= self.depth and not self.cancel_event.is_set():
                with self._lock:
                    batch = [url for url in frontier if url not in self.visited_urls]
                    self.visited_urls.update(batch)
                if not batch:
                    break
                self.log.info(f"Crawling depth {current_depth}: {len(batch)} page(s)")
                next_frontier = set()
                futures = {executor.submit(self._fetch_page, url, current_depth == 0): url for url in batch}
                for future in concurrent.futures.as_completed(futures):
                    url = futures[future]
                    try:
                        next_frontier.update(future.result())
                    except Exception as e:
                        self.log.error(f"Error crawling {url}: {e}")
                with self._lock:
                    frontier = sorted(u for u in next_frontier if u not in self.visited_urls)
                current_depth += 1

        self.log.info(f"{Fore.GREEN}Crawling complete. Visited {len(self.visited_urls)} page(s), found {len(self.document_urls)} document(s){Style.RESET_ALL}")

        self._capture_site_screenshots()

    def _fetch_page(self, url, is_seed=False):
        """Fetch one page; record documents and forms; return same-site page links."""
        if self.cancel_event.is_set():
            return []
        try:
            response = self._http_get(url)
        except requests.RequestException as e:
            self.log.warning(f"Request failed for {url}: {e}")
            return []

        with response:
            final_url = self._normalize_url(response.url) or url
            if final_url != url:
                with self._lock:
                    self.visited_urls.add(final_url)
                if is_seed:
                    # Follow the seed's redirect target (e.g. apex -> www, http -> https, new host)
                    self._allowed_hosts.add(self._site_key(final_url))
                    self.target_url = final_url
            if response.status_code != 200:
                self.log.debug(f"{url} returned HTTP {response.status_code}")
                return []
            content_type = response.headers.get('Content-Type', '').lower()
            if 'html' not in content_type:
                self._capture_document_response(final_url, response, content_type)
                return []
            body = self._read_capped(response, MAX_PAGE_BYTES)
        if body is None:
            self.log.warning(f"Skipping {url}: page exceeds {MAX_PAGE_BYTES // (1024 * 1024)} MB")
            return []

        charset = None
        match = re.search(r'charset=([\w\-]+)', content_type)
        if match:
            charset = match.group(1)
        soup = BeautifulSoup(body, 'html.parser', from_encoding=charset)

        base_url = final_url
        base_tag = soup.find('base', href=True)
        if base_tag:
            base_url = self._normalize_url(base_tag['href'], final_url) or final_url

        forms = soup.find_all('form')
        if forms:
            sensitive = self._identify_sensitive_forms(final_url, forms)
            if sensitive:
                with self._lock:
                    self._pending_form_pages.setdefault(final_url, sensitive)

        candidates = []
        for tag_name, attr in (('a', 'href'), ('area', 'href'), ('iframe', 'src'), ('frame', 'src'),
                               ('img', 'src'), ('link', 'href')):
            for tag in soup.find_all(tag_name, **{attr: True}):
                candidates.append((tag_name, tag[attr]))

        page_links = []
        for tag_name, raw in candidates:
            link = self._normalize_url(raw, base_url)
            if not link or not self._same_site(link):
                continue
            ext = self._url_extension(link)
            if ext in self.interesting_extensions:
                with self._lock:
                    is_new = link not in self.document_urls
                    self.document_urls.add(link)
                if is_new:
                    self.log.info(f"Found document to analyze: {link} ({ext})")
                    self._queue_download(link)
            elif tag_name in ('a', 'area', 'iframe', 'frame') and ext not in self.SKIP_CRAWL_EXTENSIONS:
                page_links.append(link)
        return page_links

    # ------------------------------------------------------------------
    # Forms
    # ------------------------------------------------------------------

    @staticmethod
    def _page_name(url):
        parsed = urlparse(url)
        page_name = parsed.path.strip('/') or "homepage"
        page_name = re.sub(r'[^\w\-]', '_', page_name)
        page_name = re.sub(r'_+', '_', page_name)[:50]
        return f"{page_name}_{hashlib.sha1(url.encode('utf-8')).hexdigest()[:6]}"

    def _identify_sensitive_forms(self, url, forms):
        """Return descriptors for the non-search, sensitive forms on a page."""
        page_name = self._page_name(url)
        sensitive_forms = []
        for i, form_element in enumerate(forms):
            if self._is_search_form(form_element):
                self.log.debug(f"Skipping search form on {url}")
                continue
            if self._is_sensitive_form(form_element):
                form_attrs = self._extract_form_attributes(form_element)
                sensitive_forms.append({
                    'url': url,
                    'form_index': i + 1,
                    'form_id': f"{page_name}_{i + 1}",
                    'title': self._create_form_title(form_element, form_attrs, i),
                    'attributes': form_attrs,
                    'page_name': page_name
                })
        if sensitive_forms:
            self.log.info(f"Found {len(sensitive_forms)} sensitive form(s) on {url}")
        return sensitive_forms

    def _capture_site_screenshots(self):
        """Landing page plus every page with sensitive forms, in one browser session."""
        if self.cancel_event.is_set() or not self.target_url:
            return
        if not self.screenshots:
            # Forms are still recorded; only their captures are skipped.
            for url, forms in sorted(self._pending_form_pages.items()):
                for form in forms:
                    form['screenshot_path'] = None
                    self.form_data.append(form)
            return
        host = sanitize_filename(urlparse(self.target_url).netloc or "website")
        landing_path = os.path.join(self.output_dir, "screenshots", f"{host}_screenshot.png")
        form_dir = os.path.join(self.output_dir, "form_screenshots")
        jobs = [(self.target_url, landing_path, False)]
        for url, forms in sorted(self._pending_form_pages.items()):
            if url != self.target_url:
                jobs.append((url, os.path.join(form_dir, f"{forms[0]['page_name']}_full.png"), True))
        self.log.info(f"Capturing {len(jobs)} screenshot(s) with headless Chrome")
        results = self._capture_screenshots(jobs)
        self.landing_screenshot = results.get(self.target_url)
        for url, forms in sorted(self._pending_form_pages.items()):
            for form in forms:
                form['screenshot_path'] = results.get(url) or (self.landing_screenshot if url == self.target_url else None)
                self.form_data.append(form)

    def _is_search_form(self, form_element):
        """Determine if a form is a search form"""
        # Check role attribute
        if form_element.get('role') == 'search':
            return True
            
        # Check class attribute
        if form_element.get('class'):
            classes = form_element['class'] if isinstance(form_element['class'], list) else [form_element['class']]
            if any('search' in c.lower() for c in classes):
                return True
                
        # Check for search input types
        search_inputs = form_element.find_all('input', {'type': 'search'})
        if search_inputs:
            return True
                
        # Check for search in action URL
        action = form_element.get('action', '')
        if 'search' in action.lower():
            return True
                
        # Look for other common search form indicators
        # Fixed the deprecated 'text' argument, replaced with 'string'
        if form_element.find('button', string=re.compile(r'search|find', re.I)):
            return True
            
        return False
    
    def _is_sensitive_form(self, form_element):
        """Determine if a form collects sensitive information"""
        # Login forms typically have password fields
        if form_element.find('input', {'type': 'password'}):
            return True
            
        # Registration/signup forms
        if form_element.find('input', {'name': re.compile(r'register|signup|sign-up|create|account', re.I)}):
            return True
            
        # Contact forms
        contact_fields = form_element.find_all('input', {'name': re.compile(r'name|email|contact|phone|message', re.I)})
        if len(contact_fields) >= 2:
            return True
        
        # Forms with multiple text inputs (likely collecting information)
        text_inputs = form_element.find_all('input', {'type': 'text'})
        if len(text_inputs) >= 3:
            return True
            
        # Forms with textareas (comments, messages, etc.)
        if form_element.find('textarea'):
            return True
            
        # Check for common sensitive form keywords in various attributes
        form_html = str(form_element)
        sensitive_keywords = ['login', 'signin', 'sign-in', 'register', 'signup', 'sign-up', 
                             'contact', 'subscribe', 'newsletter', 'account', 'profile',
                             'checkout', 'payment', 'billing', 'shipping', 'order']
                             
        for keyword in sensitive_keywords:
            if re.search(fr'\b{keyword}\b', form_html, re.I):
                return True
                    
        return False
    
    def _extract_form_attributes(self, form_element):
        """Extract important attributes from a form element"""
        form_attrs = {}
        
        for attr in ['id', 'name', 'action', 'method', 'class', 'role']:
            if form_element.get(attr):
                form_attrs[attr] = form_element[attr]
                
        return form_attrs
    
    def _create_form_title(self, form_element, form_attrs, index):
        """Create a descriptive title for a form"""
        # Start with a default form title
        form_title = f"Form {index+1}"
        
        # Check for common form types
        if form_element.find('input', {'type': 'password'}):
            form_title = "Login Form"
        elif form_element.find('input', {'name': re.compile(r'register|signup|sign-up', re.I)}):
            form_title = "Registration Form"
        elif form_element.find('textarea') and form_element.find('input', {'name': re.compile(r'email', re.I)}):
            form_title = "Contact Form"
        elif form_element.find('input', {'name': re.compile(r'newsletter|subscribe', re.I)}):
            form_title = "Newsletter Subscription"
        elif form_element.find('input', {'name': re.compile(r'checkout|payment|billing', re.I)}):
            form_title = "Payment Form"
            
        # Use ID or name if available and no specific type was identified
        if form_title == f"Form {index+1}":
            if 'id' in form_attrs:
                form_title = f"Form: {form_attrs['id']}"
            elif 'name' in form_attrs:
                form_title = f"Form: {form_attrs['name']}"
        
        return form_title

    def _generate_form_screenshots_section(self, f):
        """Generate a section showing all form screenshots found while crawling"""
        if not self.form_data:
            return

        f.write("<div class='section'>")
        f.write("<h2>WEBSITE FORMS</h2>")
        f.write("<p>The following forms were discovered while crawling the website:</p>")

        if len(self.form_data) <= 3:
            for form in self.form_data:
                self._generate_single_form_display(f, form)
        else:
            f.write("<div class='gallery' style='display: grid; grid-template-columns: repeat(auto-fill, minmax(250px, 1fr)); gap: 20px;'>")
            for form in self.form_data:
                self._generate_form_thumbnail(f, form)
            f.write("</div>")
            self._add_lightbox_script(f)

        f.write("</div>")

    def _form_screenshot_src(self, form):
        path = form.get('screenshot_path')
        if not path or not os.path.exists(path):
            return None
        cache = self.__dict__.setdefault('_data_uri_cache', {})
        if path not in cache:
            cache[path] = self._image_data_uri(path)
        return cache[path]

    def _generate_single_form_display(self, f, form):
        """Generate HTML for displaying a single form in full size"""
        f.write("<div class='form-container' style='margin-bottom: 30px;'>")
        f.write(f"<h3>{esc(form['title'])}</h3>")
        f.write(f"<p>Found on page: <a href='{safe_href(form['url'])}' target='_blank' rel='noopener noreferrer'>{esc(form['url'])}</a></p>")

        if form['attributes']:
            f.write("<p><strong>Form attributes:</strong></p><ul>")
            for attr, value in form['attributes'].items():
                if isinstance(value, list):
                    value = " ".join(map(str, value))
                f.write(f"<li>{esc(attr)}: {esc(value)}</li>")
            f.write("</ul>")

        src = self._form_screenshot_src(form)
        if src:
            f.write(f"""
        <div style="text-align: center; margin: 20px 0; overflow: auto;">
            <img src="{src}" alt="{esc(form['title'])}" class="zoomable" style="max-width: 100%; border: 1px solid #ddd; border-radius: 5px; box-shadow: 0 2px 5px rgba(0,0,0,0.1); cursor: zoom-in;" />
        </div>
        """)
        else:
            f.write("<p><em>Screenshot not available.</em></p>")
        f.write("</div>")

    def _generate_form_thumbnail(self, f, form):
        """Generate HTML for displaying a form as a thumbnail in a gallery"""
        src = self._form_screenshot_src(form)
        image_html = (f'<img src="{src}" alt="{esc(form["title"])}" style="width: 100%; height: 180px; object-fit: cover; cursor: pointer;" />'
                      if src else '<div style="height: 180px; background: #eee;"></div>')
        f.write(f"""
        <div class="gallery-item">
            <a href="{safe_href(form['url'])}" target="_blank" rel="noopener noreferrer" class="form-link" data-form-id="{esc(form['form_id'])}">
                <div class="thumbnail-container" style="position: relative; overflow: hidden; border-radius: 5px; box-shadow: 0 2px 5px rgba(0,0,0,0.1);">
                    {image_html}
                    <div class="thumbnail-title" style="position: absolute; bottom: 0; left: 0; right: 0; background: rgba(0,0,0,0.7); color: white; padding: 8px; font-size: 14px; text-align: center; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">
                        {esc(form['title'])}
                    </div>
                </div>
            </a>
        </div>
        """)

    def _add_lightbox_script(self, f):
        """Add JavaScript for a lightbox/modal viewer for the form gallery"""
        form_data = {}
        for form in self.form_data:
            attributes = {k: (" ".join(map(str, v)) if isinstance(v, list) else str(v))
                          for k, v in form['attributes'].items()}
            form_data[form['form_id']] = {
                'title': form['title'],
                'url': form['url'],
                'attributes': attributes,
            }

        f.write("""
        <div id="form-modal" style="display: none; position: fixed; z-index: 1000; left: 0; top: 0; width: 100%; height: 100%; background-color: rgba(0,0,0,0.8);">
            <div class="modal-content" style="position: relative; margin: 5% auto; padding: 20px; width: 80%; max-width: 1000px; animation: modalopen 0.3s;">
                <span class="close-modal" style="position: absolute; top: 15px; right: 25px; color: white; font-size: 35px; font-weight: bold; cursor: pointer;">&times;</span>
                <div class="modal-body" style="padding: 20px; background: white; border-radius: 5px;">
                    <h3 id="modal-title" style="margin-top: 0;"></h3>
                    <p id="modal-url"></p>
                    <div id="modal-attributes" style="margin-bottom: 15px;"></div>
                    <div style="text-align: center;">
                        <img id="modal-image" style="max-width: 100%; max-height: 70vh; border: 1px solid #ddd;" />
                    </div>
                    <div style="margin-top: 15px; text-align: center;">
                        <a id="modal-link" href="#" target="_blank" rel="noopener noreferrer" class="modal-button" style="display: inline-block; padding: 8px 16px; background-color: #3498db; color: white; text-decoration: none; border-radius: 4px;">
                            Go to Form Page
                        </a>
                    </div>
                </div>
            </div>
        </div>
        <style>
            @keyframes modalopen {
                from {opacity: 0; transform: scale(0.8);}
                to {opacity: 1; transform: scale(1);}
            }
        </style>
        <script>
        document.addEventListener('DOMContentLoaded', function() {
            const formData = """)
        f.write(json_for_script(form_data))
        f.write(""";
            const modal = document.getElementById('form-modal');
            const modalTitle = document.getElementById('modal-title');
            const modalUrl = document.getElementById('modal-url');
            const modalAttributes = document.getElementById('modal-attributes');
            const modalImage = document.getElementById('modal-image');
            const modalLink = document.getElementById('modal-link');
            const closeModal = document.querySelector('.close-modal');

            function isHttp(url) {
                try { return ['http:', 'https:'].includes(new URL(url, location.href).protocol); }
                catch (e) { return false; }
            }

            document.querySelectorAll('.form-link').forEach(link => {
                link.addEventListener('click', function(e) {
                    e.preventDefault();
                    const form = formData[this.getAttribute('data-form-id')];
                    if (!form) return;

                    modalTitle.textContent = form.title;
                    modalUrl.textContent = 'Found on: ' + form.url;

                    // Build the attribute list with DOM APIs (no innerHTML on target-controlled data)
                    modalAttributes.replaceChildren();
                    const keys = Object.keys(form.attributes);
                    if (keys.length > 0) {
                        const heading = document.createElement('strong');
                        heading.textContent = 'Form attributes:';
                        const list = document.createElement('ul');
                        for (const key of keys) {
                            const item = document.createElement('li');
                            item.textContent = key + ': ' + form.attributes[key];
                            list.appendChild(item);
                        }
                        modalAttributes.append(heading, list);
                    }

                    const thumb = this.querySelector('img');
                    if (thumb) { modalImage.src = thumb.src; modalImage.style.display = ''; }
                    else { modalImage.removeAttribute('src'); modalImage.style.display = 'none'; }
                    modalLink.href = isHttp(form.url) ? form.url : '#';

                    modal.style.display = 'block';
                    document.body.style.overflow = 'hidden';
                });
            });

            function closeModalFunc() {
                modal.style.display = 'none';
                document.body.style.overflow = 'auto';
            }
            closeModal.addEventListener('click', closeModalFunc);
            window.addEventListener('click', event => { if (event.target === modal) closeModalFunc(); });
            document.addEventListener('keydown', event => {
                if (event.key === 'Escape' && modal.style.display === 'block') closeModalFunc();
            });
        });
        </script>
        """)

    # ------------------------------------------------------------------
    # Screenshots (headless Chrome, invoked directly - no WebDriver)
    # ------------------------------------------------------------------

    _chrome_path_cache = None

    @classmethod
    def find_chrome(cls):
        """Locate a Chrome/Chromium binary (cached). SIDIKJARI_CHROME overrides discovery."""
        if cls._chrome_path_cache is None:
            cls._chrome_path_cache = _find_chrome_binary() or ""
        return cls._chrome_path_cache or None

    def _capture_screenshots(self, jobs):
        """Capture [(url, output_path, full_page), ...] with one headless Chrome.
        Returns {url: saved_path_or_None}."""
        results = {url: None for url, _, _ in jobs}
        chrome = self.find_chrome()
        if not chrome:
            self.log.warning("Chrome/Chromium not found - screenshots disabled (set SIDIKJARI_CHROME to the binary path)")
            return results
        if os.name == "nt":
            for url, path, full_page in jobs:
                if not self.cancel_event.is_set():
                    results[url] = self._screenshot_cli(chrome, url, path, full_page)
            return results

        session = None
        try:
            for url, path, full_page in jobs:
                if self.cancel_event.is_set():
                    break
                if self._normalize_url(url) is None:
                    continue
                for attempt in (1, 2):
                    try:
                        if session is None:
                            session = ChromeSession(chrome, self.user_agent, self.log,
                                                    should_stop=self.cancel_event.is_set)
                            session.start()
                        self._rate_limiter.wait()
                        saved, note = session.capture(
                            url, path, width=1366 if full_page else 1920, height=900 if full_page else 1080,
                            full_page=full_page, load_timeout=self.screenshot_timeout)
                        if saved:
                            self.log.info(f"Screenshot saved to {saved}" + (f" ({note})" if note else ""))
                        else:
                            self.log.warning(f"No screenshot for {url}: {note}")
                        results[url] = saved
                        break
                    except (CDPError, TimeoutError, OSError, ValueError) as e:
                        retry = attempt == 1
                        self.log.warning(f"Chrome error capturing {url}: {e}" +
                                         ("; retrying with a fresh browser" if retry else ""))
                        if session is not None:
                            session.close()
                            session = None
                        if not retry:
                            break
        finally:
            if session is not None:
                session.close()
        return results

    def _screenshot_cli(self, chrome, url, output_path, full_page=False):
        """Windows fallback: Chrome's --screenshot switch (no DevTools pipe support)."""
        width, height = (1366, 4000) if full_page else (1920, 1080)
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="sidikjari-chrome-") as profile_dir:
            cmd = [chrome, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
                   "--ignore-certificate-errors", f"--user-data-dir={profile_dir}",
                   f"--user-agent={self.user_agent}", f"--window-size={width},{height}",
                   f"--virtual-time-budget={self.screenshot_timeout * 1000}",
                   f"--screenshot={output_path}", url]
            self._rate_limiter.wait()
            try:
                subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=self.screenshot_timeout + 45, check=False)
            except (subprocess.TimeoutExpired, OSError) as e:
                self.log.warning(f"Headless Chrome failed capturing {url}: {e}")
                return None
        if os.path.exists(output_path) and os.path.getsize(output_path) > 0:
            self.log.info(f"Screenshot saved to {output_path}")
            return output_path
        self.log.warning(f"Failed to capture screenshot for {url}")
        return None

    def close(self):
        """Release per-run resources (HTTP session of the calling thread, log file)."""
        session = getattr(self._thread_local, "session", None)
        if session is not None:
            session.close()

    def _close_log(self):
        for handler in self.log.handlers[:]:
            self.log.removeHandler(handler)
            handler.close()

    def cancel(self):
        """Request cancellation; workers stop at their next checkpoint."""
        self.cancel_event.set()
        self.log.warning("Cancellation requested")

    def _checkpoint(self):
        if self.cancel_event.is_set():
            raise ScanCancelled()

    # ------------------------------------------------------------------
    # Downloading
    # ------------------------------------------------------------------

    def _start_download_pool(self):
        """Downloads start as soon as the crawler finds a document, on their own pool,
        sharing the global rate limiter with the crawl."""
        self._documents_dir = os.path.join(self.output_dir, "documents")
        os.makedirs(self._documents_dir, exist_ok=True)
        with self._lock:
            if getattr(self, "_download_pool", None) is None:
                self._download_pool = concurrent.futures.ThreadPoolExecutor(
                    max_workers=self.threads, thread_name_prefix="sidikjari-download")
                self._download_futures = {}

    def _queue_download(self, url):
        with self._lock:
            pool = getattr(self, "_download_pool", None)
            if pool is None or url in self._download_futures or self.cancel_event.is_set():
                return
            self._download_futures[url] = pool.submit(self._download_document, url, self._documents_dir)

    def _shutdown_downloads(self):
        with self._lock:
            pool = getattr(self, "_download_pool", None)
            self._download_pool = None
        if pool is not None:
            pool.shutdown(wait=True, cancel_futures=True)

    def download_documents(self):
        """Wait for the downloads queued during the crawl (queueing any not yet started)."""
        self._start_download_pool()
        captured = {self.source_urls.get(fp) for fp in self.file_paths}
        for url in sorted(self.document_urls - captured):
            self._queue_download(url)
        with self._lock:
            futures = dict(self._download_futures)
        pending = sum(1 for fut in futures.values() if not fut.done())
        self.log.info(f"{Fore.GREEN}{len(futures) - pending} of {len(futures)} documents already fetched during the crawl; "
                      f"waiting for {pending}{Style.RESET_ALL}")
        for future in concurrent.futures.as_completed(futures.values()):
            doc_url = next(url for url, fut in futures.items() if fut is future)
            try:
                file_path = future.result()
                if file_path:
                    with self._lock:
                        self.file_paths.add(file_path)
            except concurrent.futures.CancelledError:
                pass
            except Exception as e:
                self.log.error(f"Error downloading {doc_url}: {e}")
        self._shutdown_downloads()
        self.log.info(f"{Fore.GREEN}Downloaded {len(self.file_paths)} documents{Style.RESET_ALL}")

    @staticmethod
    def _local_filename(url):
        """Unique, filesystem-safe name: <sha1(url)[:10]>_<decoded basename>."""
        basename = unquote(os.path.basename(urlparse(url).path)) or "document"
        digest = hashlib.sha1(url.encode('utf-8')).hexdigest()[:10]
        return f"{digest}_{sanitize_filename(basename)}"

    def _download_document(self, url, output_dir):
        """Downloads a single document (streamed, size-capped). Returns local path or None."""
        if self.cancel_event.is_set():
            return None
        try:
            response = self._http_get(url, timeout=self.timeout)
        except requests.RequestException as e:
            self.log.warning(f"Failed to download {url}: {e}")
            return None
        with response:
            if response.status_code != 200:
                self.log.warning(f"Failed to download {url}, status code: {response.status_code}")
                return None
            return self._store_response(url, response, output_dir)

    @staticmethod
    def _response_filename(response, url):
        """Filename from Content-Disposition, else the URL path."""
        disposition = response.headers.get('Content-Disposition', '')
        match = (re.search(r"filename\*\s*=\s*(?:[\w-]+'[^']*')?([^;]+)", disposition, re.I)
                 or re.search(r'filename\s*=\s*"?([^";]+)"?', disposition, re.I))
        if match:
            return os.path.basename(unquote(match.group(1).strip().strip('"')).replace('\\', '/'))
        return unquote(os.path.basename(urlparse(url).path))

    def _store_response(self, url, response, output_dir, filename=None):
        """Stream an open 200 response to disk. Returns the local path or None."""
        length = response.headers.get('Content-Length')
        if length and length.isdigit() and int(length) > self.max_file_bytes:
            self.log.warning(f"Skipping {url}: {int(length)} bytes exceeds --max-file-size")
            return None
        name = filename or self._response_filename(response, url) or "document"
        digest = hashlib.sha1(url.encode('utf-8')).hexdigest()[:10]
        file_path = os.path.join(output_dir, f"{digest}_{sanitize_filename(name)}")
        temp_path = file_path + ".part"
        try:
            written = 0
            with open(temp_path, 'wb') as fh:
                for chunk in response.iter_content(chunk_size=65536):
                    if self.cancel_event.is_set():
                        raise ValueError("cancelled")
                    written += len(chunk)
                    if written > self.max_file_bytes:
                        raise ValueError("exceeds --max-file-size")
                    fh.write(chunk)
            ext = os.path.splitext(file_path)[1].lower().lstrip('.')
            if ext not in ('htm', 'html', 'xml', 'txt', 'svg', 'rss', 'atom') and self._looks_like_html(temp_path):
                raise ValueError("server returned an HTML page instead of the file (soft 404 / login page)")
            os.replace(temp_path, file_path)
        except (requests.RequestException, OSError, ValueError) as e:
            self.log.warning(f"Failed to download {url}: {e}")
            if os.path.exists(temp_path):
                os.remove(temp_path)
            return None

        last_modified = response.headers.get('Last-Modified')
        with self._lock:
            self.source_urls[file_path] = url
            if last_modified:
                self.server_last_modified[file_path] = last_modified
        self.log.info(f"Downloaded {url} to {file_path}")
        return file_path

    @staticmethod
    def _looks_like_html(path):
        try:
            with open(path, 'rb') as fh:
                head = fh.read(512).lstrip().lower()
        except OSError:
            return False
        return head.startswith((b'<!doctype html', b'<html', b'<head', b'<body'))

    def _capture_document_response(self, url, response, content_type):
        """A crawled link answered with a file (e.g. /download.aspx?id=7 -> PDF): keep it,
        named from Content-Disposition or the MIME type, without fetching it again."""
        import mimetypes
        name = self._response_filename(response, url)
        ext = os.path.splitext(name)[1].lower().lstrip('.')
        if ext not in self.interesting_extensions:
            guessed = (mimetypes.guess_extension(content_type.split(';')[0].strip()) or '').lstrip('.')
            guessed = {'jpe': 'jpg', 'jpeg': 'jpg', 'ksh': 'txt', 'bat': 'txt'}.get(guessed, guessed)
            if guessed not in self.interesting_extensions:
                return
            name = f"{name or 'document'}.{guessed}"
        with self._lock:
            if url in self.document_urls:
                return
            self.document_urls.add(url)
        self.log.info(f"Found document to analyze: {url} ({os.path.splitext(name)[1].lstrip('.')}, served as {content_type or 'unknown type'})")
        documents_dir = os.path.join(self.output_dir, "documents")
        os.makedirs(documents_dir, exist_ok=True)
        file_path = self._store_response(url, response, documents_dir, filename=name)
        if file_path:
            with self._lock:
                self.file_paths.add(file_path)

    # ------------------------------------------------------------------
    # Metadata extraction
    # ------------------------------------------------------------------

    def extract_all_metadata(self):
        """Extracts metadata from all downloaded files, then from anything those files
        contained (archive members, attachments, embedded objects), up to the depth limit."""
        files = sorted(self.file_paths)
        self.log.info(f"{Fore.GREEN}Extracting metadata from {len(files)} files{Style.RESET_ALL}")
        level = 0
        while files and not self.cancel_event.is_set():
            exif_results = self._run_exiftool_batch(files)
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
                futures = {executor.submit(self._process_file, fp, exif_results.get(fp)): fp for fp in files}
                for future in concurrent.futures.as_completed(futures):
                    file_path = futures[future]
                    try:
                        future.result()
                    except Exception as e:
                        self.log.error(f"Error processing {file_path}: {e}")
                        self.log.debug("traceback", exc_info=True)
            files = sorted(self._take_container_children())
            if files:
                level += 1
                with self._lock:
                    self.file_paths.update(files)
                self.log.info(f"Analyzing {len(files)} file(s) extracted from containers (level {level})")

        self._analyze_metadata()

    def _new_doc_record(self, file_path, extension):
        return {
            'filename': os.path.basename(file_path),
            'file_path': file_path,
            'file_size': os.path.getsize(file_path),
            'file_type': extension,
            'source_url': self.source_urls.get(file_path) or self._container_info.get(file_path, {}).get('source'),
            'container': os.path.basename(self._container_info[file_path]['parent']) if file_path in self._container_info else None,
            'server_last_modified': self.server_last_modified.get(file_path),
            'creation_date': None,
            'modification_date': None,
            'authors': set(),
            'software': set(),
            'company': None,
            'title': None,
            'subject': None,
            'keywords': set(),
            'found_emails': set(),
            'found_urls': set(),
            'found_paths': set(),
            'found_hostnames': set(),
            'found_ip_addresses': set(),
            'creation_tool': None,
            'os_info': None,
            'gps_data': None,
            'device_info': None,
            'all_metadata': {},
            'exiftool_metadata': {},
            'findings': {},
        }

    def _doc(self, file_path):
        """Return the record for a file, creating it if needed."""
        with self._lock:
            record = self.document_metadata.get(file_path)
            if record is None:
                ext = os.path.splitext(file_path)[1].lower().lstrip('.')
                record = self._new_doc_record(file_path, ext)
                self.document_metadata[file_path] = record
            return record

    @staticmethod
    def _clean_value(value):
        if value is None:
            return None
        if isinstance(value, bytes):
            value = value.decode('utf-8', errors='replace')
        value = str(value).strip().strip('\x00').strip()
        return value or None

    def _add_user(self, file_path, value):
        value = self._clean_value(value)
        if value:
            value = value.strip('\'" ') or None
        if not value:
            return
        with self._lock:
            self.users.add(value)
        if file_path:
            self._doc(file_path)['authors'].add(value)

    def _add_software(self, file_path, value):
        value = self._clean_value(value)
        if not value:
            return
        with self._lock:
            self.software.add(value)
        if file_path:
            self._doc(file_path)['software'].add(value)

    def _process_file(self, file_path, exif_metadata=None):
        """Process a single file to extract metadata"""
        if self.cancel_event.is_set():
            return
        extension = os.path.splitext(file_path)[1].lower().lstrip('.')
        record = self._doc(file_path)

        if exif_metadata:
            record['exiftool_metadata'] = exif_metadata
            record['all_metadata'].update(self._flatten_metadata(exif_metadata))
            self._process_key_metadata_fields(file_path, exif_metadata)

        self._extract_filesystem_metadata(file_path)

        extractor = self.interesting_extensions.get(extension)
        if extractor:
            extractor(file_path)
        else:
            self.log.warning(f"No specific metadata extractor available for {file_path}")

    def _flatten_metadata(self, metadata, prefix=''):
        """Flatten nested metadata dictionaries for easier access and reporting"""
        result = {}
        if not metadata or not isinstance(metadata, dict):
            return result

        for key, value in metadata.items():
            new_key = f"{prefix}{key}" if prefix else key
            if isinstance(value, dict):
                result.update(self._flatten_metadata(value, f"{new_key}."))
            elif isinstance(value, list):
                if value and all(isinstance(item, dict) for item in value):
                    for i, item in enumerate(value):
                        result.update(self._flatten_metadata(item, f"{new_key}[{i}]."))
                else:
                    result[new_key] = ", ".join(str(item) for item in value)
            else:
                result[new_key] = value
        return result

    def _extract_filesystem_metadata(self, file_path):
        """Record filesystem timestamps. They only stand in for document dates in local mode:
        for downloaded files they are just the download time."""
        try:
            stat_info = os.stat(file_path)
            if hasattr(stat_info, 'st_birthtime'):  # macOS / BSD
                creation_time = datetime.fromtimestamp(stat_info.st_birthtime)
            else:  # ctime is inode change time on Linux, creation time on Windows
                creation_time = datetime.fromtimestamp(stat_info.st_ctime)
            modification_time = datetime.fromtimestamp(stat_info.st_mtime)
            access_time = datetime.fromtimestamp(stat_info.st_atime)

            record = self._doc(file_path)
            all_md = record['all_metadata']
            all_md['filesystem.creation_time'] = creation_time.isoformat()
            all_md['filesystem.modification_time'] = modification_time.isoformat()
            all_md['filesystem.access_time'] = access_time.isoformat()
            all_md['filesystem.size'] = stat_info.st_size
            all_md['filesystem.permissions'] = oct(stat_info.st_mode & 0o7777)
            if record.get('server_last_modified'):
                all_md['http.last_modified'] = record['server_last_modified']

            if self.use_filesystem_dates and file_path not in self._container_info:  # extracted files: extraction time
                if not record['creation_date']:
                    record['creation_date'] = creation_time.isoformat()
                if not record['modification_date']:
                    record['modification_date'] = modification_time.isoformat()
        except OSError as e:
            self.log.error(f"Error extracting filesystem metadata for {file_path}: {e}")

    def _run_exiftool_batch(self, files):
        """Run exiftool over all files in a few batched processes. Returns {path: metadata}."""
        results = {}
        if not files:
            return results

        base_opts = ['-charset', 'filename=utf8', '-a', '-u', '-g', '-j', '-c', '%.8f', '-x', 'Thumbnail*']
        batch_files = [fp for fp in files if '\n' not in fp and '\r' not in fp]
        batches = [batch_files[i:i + EXIFTOOL_BATCH_SIZE] for i in range(0, len(batch_files), EXIFTOOL_BATCH_SIZE)]

        def run_batch(batch):
            batch_results = {}
            fd, argfile = tempfile.mkstemp(prefix="sidikjari-exif-", suffix=".args")
            try:
                with os.fdopen(fd, 'w', encoding='utf-8') as fh:
                    fh.write("\n".join(batch) + "\n")
                cmd = [self.exiftool_path] + base_opts + ['-@', argfile]
                proc = subprocess.run(cmd, capture_output=True, timeout=600)
                stdout = proc.stdout.decode('utf-8', errors='replace').strip()
                if stdout:
                    for item in json.loads(stdout):
                        source = item.get('SourceFile')
                        if source:
                            batch_results[source] = item
            except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as e:
                self.log.error(f"exiftool batch failed: {e}")
            finally:
                try:
                    os.remove(argfile)
                except OSError:
                    pass
            return batch_results

        workers = max(1, min(4, self.threads, len(batches)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            for batch_result in executor.map(run_batch, batches):
                results.update(batch_result)

        # exiftool echoes paths as given, but normalize in case it did not
        normalized = {os.path.normpath(k): v for k, v in results.items()}
        final = {}
        for fp in files:
            meta = results.get(fp) or normalized.get(os.path.normpath(fp))
            if meta is None:
                meta = self._exiftool_single(fp)
            if meta:
                final[fp] = meta
        self.log.info(f"exiftool returned metadata for {len(final)}/{len(files)} files")
        return final

    def _exiftool_single(self, file_path):
        """Fallback for a file the batch run could not read (ungrouped output)."""
        try:
            proc = subprocess.run([self.exiftool_path, '-j', '-a', '-u', '-c', '%.8f', file_path],
                                  capture_output=True, timeout=120)
            stdout = proc.stdout.decode('utf-8', errors='replace').strip()
            if stdout:
                data = json.loads(stdout)
                if data and isinstance(data, list):
                    return data[0]
        except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as e:
            self.log.error(f"Error running exiftool on {file_path}: {e}")
        return {}

    def _process_key_metadata_fields(self, file_path, metadata):
        """Process key metadata fields for intelligence gathering"""
        record = self._doc(file_path)

        def values_of(field):
            value = self._get_nested_field(metadata, field)
            if value is None or value == "":
                return []
            return value if isinstance(value, list) else [value]

        author_fields = ['Author', 'Creator', 'Artist', 'Owner', 'By-line', 'OwnerName',
                         'LastModifiedBy', 'Manager', 'XMP:Creator', 'PDF:Author']
        for field in author_fields:
            for value in values_of(field):
                self._add_user(file_path, value)

        # Office Application/AppVersion are handled by _extract_ooxml_properties
        software_fields = ['Software', 'Producer', 'CreatorTool', 'Generator', 'SourceProgram',
                           'PDF:Producer', 'XMP:CreatorTool', 'HistorySoftwareAgent', 'AppName',
                           'Encoder', 'WritingApp', 'MuxingApp', 'ProcessingSoftware', 'HostComputer']
        for field in software_fields:
            for value in values_of(field):
                self._add_software(file_path, value)

        company = self._get_nested_field(metadata, 'Company')
        if company and not record['company']:
            record['company'] = self._clean_value(company)

        # Every remaining string value can carry paths, addresses or hostnames
        # (Template, Comments, HyperlinkBase, XMP history, DSC headers, ...)
        for group, values in metadata.items():
            if group in ('SourceFile', 'File', 'ExifTool', 'System') or not isinstance(values, (dict, str, list)):
                continue
            if isinstance(values, dict):
                for key, value in values.items():
                    if key.endswith(('DocumentID', 'InstanceID', 'Namespace')) or key in ('XMPToolkit',) \
                            or re.search(r'version|build', key, re.IGNORECASE):
                        continue
                    self._scan_value(file_path, value)
            else:
                self._scan_value(file_path, values)
        for key in ('Template', 'HyperlinkBase', 'LinkedFile', 'DerivedFromFilePath', 'IngredientsFilePath'):
            value = self._get_nested_field(metadata, key)
            if value and str(value).lower() not in ('normal.dotm', 'normal.dot', 'normal'):
                self._add_finding(file_path, 'external_references', f"{key}: {value}")

        for field in ['Title', 'DocumentName', 'Headline', 'ObjectName']:
            value = self._get_nested_field(metadata, field)
            if value:
                record['title'] = value
                break

        for field in ['Subject', 'Description', 'Caption-Abstract', 'ImageDescription', 'Comment']:
            value = self._get_nested_field(metadata, field)
            if value:
                record['subject'] = value
                break

        for field in ['CreateDate', 'DateTimeOriginal', 'CreationDate', 'DateCreated']:
            value = self._get_nested_field(metadata, field)
            if value:
                record['creation_date'] = value
                break

        for field in ['ModifyDate', 'ModificationDate', 'MetadataDate']:
            value = self._get_nested_field(metadata, field)
            if value:
                record['modification_date'] = value
                break

        lat = (self._get_nested_field(metadata, 'Composite:GPSLatitude')
               or self._get_nested_field(metadata, 'GPSLatitude'))
        lon = (self._get_nested_field(metadata, 'Composite:GPSLongitude')
               or self._get_nested_field(metadata, 'GPSLongitude'))
        if lat is not None and lon is not None:
            lat_val = parse_gps_coordinate(lat, self._get_nested_field(metadata, 'GPSLatitudeRef'))
            lon_val = parse_gps_coordinate(lon, self._get_nested_field(metadata, 'GPSLongitudeRef'))
            if lat_val is not None and lon_val is not None and -90 <= lat_val <= 90 and -180 <= lon_val <= 180:
                gps = {'lat': round(lat_val, 8), 'lon': round(lon_val, 8)}
                alt = self._get_nested_field(metadata, 'GPSAltitude')
                if alt is not None:
                    gps['alt'] = alt
                record['gps_data'] = gps

        device_info = {}
        for field in ['Make', 'Model', 'LensModel', 'SerialNumber', 'InternalSerialNumber',
                      'DeviceManufacturer', 'DeviceModel', 'HostComputer']:
            value = self._get_nested_field(metadata, field)
            if value:
                device_info[field] = value
        if device_info:
            record['device_info'] = device_info

    def _get_nested_field(self, metadata, field_path):
        """Look up 'Group:Tag' exactly, or a bare 'Tag' at top level or in any exiftool group."""
        if not isinstance(metadata, dict):
            return None
        if ':' in field_path:
            group, tag = field_path.split(':', 1)
            group_data = metadata.get(group)
            if isinstance(group_data, dict):
                return group_data.get(tag)
            return metadata.get(field_path)
        if field_path in metadata and not isinstance(metadata[field_path], dict):
            return metadata[field_path]
        for group_name, group_data in metadata.items():
            if group_name in ('File', 'System', 'ExifTool'):
                continue
            if isinstance(group_data, dict) and field_path in group_data:
                return group_data[field_path]
        return None

    @staticmethod
    def _format_pdf_date(value):
        """D:YYYYMMDDHHmmSS... -> YYYY-MM-DD HH:MM:SS"""
        match = re.match(r'D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?', str(value))
        if not match:
            return None
        y, mo, d, h, mi, s = (g or '00' for g in match.groups())
        return f"{y}-{mo if mo != '00' else '01'}-{d if d != '00' else '01'} {h}:{mi}:{s}"

    def extract_pdf_metadata(self, file_path):
        """Extract PDF document-info fields and text (exiftool output is merged separately)."""
        record = self._doc(file_path)
        try:
            reader = PdfReader(file_path, strict=False)
            if reader.is_encrypted:
                try:
                    reader.decrypt("")
                except Exception:
                    self.log.info(f"PDF is encrypted, text not extracted: {file_path}")
            info = reader.metadata
            if info:
                self._add_user(file_path, info.author)
                if info.creator:
                    self._add_software(file_path, info.creator)
                    if '\\' in info.creator:
                        parts = info.creator.split('\\')
                        if len(parts) > 1:
                            self._add_user(file_path, parts[1])
                self._add_software(file_path, info.producer)
                if info.title and not record['title']:
                    record['title'] = info.title
                if info.subject and not record['subject']:
                    record['subject'] = info.subject
                if not record['creation_date'] and info.get('/CreationDate'):
                    record['creation_date'] = self._format_pdf_date(info.get('/CreationDate'))
                if not record['modification_date'] and info.get('/ModDate'):
                    record['modification_date'] = self._format_pdf_date(info.get('/ModDate'))

                for key in info:
                    try:
                        value = info[key]
                    except Exception:
                        continue
                    if isinstance(value, str):
                        record['all_metadata'].setdefault(f"pdf.info.{key.lstrip('/')}", value)
                        self._extract_from_text(value, file_path)

            extracted_text = []
            page_count = len(reader.pages)
            for page_num in range(min(page_count, MAX_PDF_TEXT_PAGES)):
                try:
                    text = reader.pages[page_num].extract_text()
                except Exception as text_e:
                    self.log.debug(f"Error extracting text from page {page_num} of {file_path}: {text_e}")
                    continue
                if text:
                    extracted_text.append(text)
                    self._extract_from_text(text, file_path)
            if page_count > MAX_PDF_TEXT_PAGES:
                self.log.info(f"{file_path}: text extracted from first {MAX_PDF_TEXT_PAGES} of {page_count} pages")
            self.document_content[file_path] = "\n".join(extracted_text)[:2000]
            self._pdf_internals(file_path, reader, page_count)
        except Exception as e:
            self.log.error(f"Error extracting PDF metadata from {file_path}: {e}")
        self._pdf_raw_markers(file_path)

    def _pdf_internals(self, file_path, reader, page_count):
        """Attachments, form fields and link targets."""
        try:
            for name, contents in (reader.attachments or {}).items():
                for data in contents:
                    self._add_finding(file_path, 'attachments', f"{name} ({len(data)} bytes)")
                    self._emit_member(file_path, name, data=data)
        except Exception as e:
            self.log.debug(f"PDF attachments unreadable in {file_path}: {e}")
        try:
            for name in (reader.get_fields() or {}):
                self._add_finding(file_path, 'form_fields', name)
        except Exception:
            pass
        uris = set()
        for page_num in range(min(page_count, MAX_PDF_TEXT_PAGES)):
            try:
                annots = reader.pages[page_num].get('/Annots') or []
                for annot in annots:
                    obj = annot.get_object()
                    action = obj.get('/A')
                    action = action.get_object() if action is not None else {}
                    for key in ('/URI', '/F', '/D'):
                        target = action.get(key)
                        if target is not None:
                            target = target.get_object()
                            if isinstance(target, dict):
                                target = target.get('/F') or target.get('/UF')
                            if isinstance(target, str) and target:
                                uris.add(target)
            except Exception:
                continue
        for uri in uris:
            self._add_finding(file_path, 'link_targets', uri)
            self._extract_from_text(uri, file_path)

    def _pdf_raw_markers(self, file_path):
        """Incremental-save revisions, JavaScript and launch actions, read from the raw bytes."""
        counts = {b'%%EOF': 0, b'/JavaScript': 0, b'/JS': 0, b'/Launch': 0, b'/EmbeddedFile': 0, b'/OpenAction': 0}
        try:
            with open(file_path, 'rb') as fh:
                tail = b''
                while True:
                    chunk = fh.read(8 << 20)
                    if not chunk:
                        break
                    data = tail + chunk
                    for marker in counts:
                        counts[marker] += data.count(marker) - tail.count(marker)
                    tail = data[-16:]
        except OSError:
            return
        if counts[b'%%EOF'] > 1:
            self._add_finding(file_path, 'pdf_structure',
                              f"{counts[b'%%EOF']} incremental revisions (earlier versions are recoverable from the file)")
        if counts[b'/JavaScript'] or counts[b'/JS']:
            self._add_finding(file_path, 'pdf_structure', "contains JavaScript")
        if counts[b'/Launch']:
            self._add_finding(file_path, 'pdf_structure', "contains /Launch actions")
        if counts[b'/OpenAction']:
            self._add_finding(file_path, 'pdf_structure', "has an /OpenAction")

    def _extract_ooxml_properties(self, file_path):
        """Read docProps/core.xml and docProps/app.xml from any OOXML (docx/xlsx/pptx) file."""
        ns = {
            'cp': 'http://schemas.openxmlformats.org/package/2006/metadata/core-properties',
            'dc': 'http://purl.org/dc/elements/1.1/',
            'ep': 'http://schemas.openxmlformats.org/officeDocument/2006/extended-properties',
        }
        record = self._doc(file_path)
        try:
            with zipfile.ZipFile(file_path) as zf:
                names = set(zf.namelist())
                if 'docProps/core.xml' in names and zf.getinfo('docProps/core.xml').file_size < MAX_ZIP_MEMBER_BYTES:
                    root = ET.fromstring(zf.read('docProps/core.xml'))
                    for tag in ('dc:creator', 'cp:lastModifiedBy'):
                        node = root.find(tag, ns)
                        if node is not None and node.text:
                            self._add_user(file_path, node.text)
                    for tag, label in (('dc:title', 'title'), ('dc:subject', 'subject')):
                        node = root.find(tag, ns)
                        if node is not None and node.text and not record[label]:
                            record[label] = node.text
                    node = root.find('cp:revision', ns)
                    if node is not None and node.text:
                        record['all_metadata'].setdefault('ooxml.revision', node.text)
                if 'docProps/app.xml' in names and zf.getinfo('docProps/app.xml').file_size < MAX_ZIP_MEMBER_BYTES:
                    root = ET.fromstring(zf.read('docProps/app.xml'))
                    app = root.find('ep:Application', ns)
                    version = root.find('ep:AppVersion', ns)
                    if app is not None and app.text:
                        self._add_software(file_path, f"{app.text} {version.text}" if version is not None and version.text else app.text)
                    for tag in ('Company', 'Manager', 'Template'):
                        node = root.find(f'ep:{tag}', ns)
                        if node is not None and node.text:
                            record['all_metadata'].setdefault(f'ooxml.{tag.lower()}', node.text)
                            if tag == 'Company' and not record['company']:
                                record['company'] = node.text
                            elif tag == 'Manager':
                                self._add_user(file_path, node.text)
                            elif tag == 'Template':
                                self._extract_from_text(node.text, file_path)
        except (zipfile.BadZipFile, ET.ParseError, KeyError, OSError) as e:
            self.log.error(f"Error reading Office properties from {file_path}: {e}")

    def _extract_from_text(self, text, file_path=None):
        """Extract emails, URLs, domains, paths, usernames and IPs from text."""
        if not text or not isinstance(text, str):
            return
        record = self._doc(file_path) if file_path else None
        found = defaultdict(set)
        if len(text) > MAX_TEXT_SCAN_CHARS:
            text = text[:MAX_TEXT_SCAN_CHARS]

        for email in _EMAIL_RE.findall(text):
            email = email.strip('.').lower()
            domain = plausible_domain(email.split('@', 1)[1], strong=True)
            if domain:
                found['emails'].add(email)
                found['domains'].add(domain)

        for url in _URL_RE.findall(text):
            url = url.rstrip('.,;:')
            if is_noise_url(url):
                continue
            found['urls'].add(url)
            domain = plausible_domain(urlparse(url).hostname or '', strong=True)
            if domain:
                found['domains'].add(domain)

        for candidate in _DOMAIN_RE.findall(text):
            domain = plausible_domain(candidate)
            if domain and not is_noise_domain(domain):
                found['domains'].add(domain)

        for path in _WIN_PATH_RE.findall(text) + _UNC_PATH_RE.findall(text):
            path = path.strip().rstrip('.,;:)]}\'"')
            if len(path) <= 3:
                continue
            found['paths'].add(path)
            match = re.search(r'\\(?:Users|Documents and Settings)\\([^\\]+)', path, re.IGNORECASE)
            if match and match.group(1).lower() not in ('public', 'all users', 'default', 'default user'):
                found['users'].add(match.group(1))
        for match in _UNIX_HOME_RE.finditer(text):
            found['paths'].add(match.group(0))
            if match.group(1).lower() not in ('shared', 'guest'):
                found['users'].add(match.group(1))

        for match in _IPV4_RE.finditer(text):
            ip = match.group(0)
            if _VERSION_CONTEXT_RE.search(text[max(0, match.start() - 12):match.start()]):
                continue
            try:
                ip_obj = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not (ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast
                    or ip.startswith('255.')):
                found['ips'].add(ip)

        with self._lock:
            self.emails.update(found['emails'])
            self.internal_domains.update(found['domains'])
            self.paths.update(found['paths'])
            self.ip_addresses.update(found['ips'])
        for user in found['users']:
            self._add_user(file_path, user)
        if record is not None:
            record['found_emails'].update(found['emails'])
            record['found_urls'].update(found['urls'])
            record['found_paths'].update(found['paths'])
            record['found_hostnames'].update(found['domains'])
            record['found_ip_addresses'].update(found['ips'])

    def _analyze_metadata(self):
        """Group findings by domain and resolve discovered domains in parallel."""
        self.log.info(f"{Fore.GREEN}Analyzing collected metadata{Style.RESET_ALL}")

        domain_data = defaultdict(lambda: {
            'users': set(),
            'emails': set(),
            'hosts': set(),
            'ips': set(),
            'software': set()
        })

        for email in self.emails:
            if '@' in email:
                username, domain = email.rsplit('@', 1)
                domain_data[domain]['users'].add(username)
                domain_data[domain]['emails'].add(email)

        def resolve(domain):
            try:
                return domain, [answer.to_text() for answer in dns_resolve(domain, 'A', lifetime=2.0)]
            except (dns.exception.DNSException, OSError, ValueError):
                return domain, []

        domains = sorted(self.internal_domains)
        if domains:
            self.log.info(f"Resolving {len(domains)} discovered domain(s)")
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, self.threads * 2)) as executor:
                for domain, ips in executor.map(resolve, domains):
                    for ip in ips:
                        domain_data[domain]['ips'].add(ip)
                        self.ip_addresses.add(ip)

        self.domain_data = domain_data

    def generate_reports(self, domain_data=None):
        """Generate the HTML report. Returns the report path, or None on failure."""
        self.log.info(f"{Fore.GREEN}Generating report{Style.RESET_ALL}")

        if domain_data:
            self.domain_data = domain_data

        target_domain = None
        if self.target_url:
            target_domain = (urlparse(self.target_url).hostname or '').lower()
            if target_domain.startswith('www.'):
                target_domain = target_domain[4:]

        domain_info = None
        target_ip = None
        if target_domain:
            try:
                target_ip = ipaddress.ip_address(target_domain.strip('[]'))
            except ValueError:
                target_ip = None
        if target_ip is not None:
            self.log.info(f"Target is an IP address ({target_ip}); skipping WHOIS/DNS domain lookups")
            if target_ip.is_global:
                self._get_ip_info(str(target_ip), str(target_ip))
            domain_info = {'is_ip': True, 'ip_addresses': [str(target_ip)]}
        elif target_domain:
            try:
                domain_info = self._analyze_domain_info(target_domain)
                self.log.info(f"Collected WHOIS data for {target_domain}")
            except Exception as e:
                self.log.error(f"Error collecting WHOIS data: {e}")

        report_path = os.path.join(self.output_dir, "Sidikjari_report.html")
        if self._generate_html_report(report_path, target_domain, domain_info):
            self.log.info(f"{Fore.GREEN}Report generated: {report_path}{Style.RESET_ALL}")
            return report_path
        return None

    def _analyze_domain_info(self, domain):
        """Gather comprehensive information about a specific domain"""
        # Initialize structure with all fields set to None or empty lists
        domain_info = {
            'registrant': {
                'name': None,
                'organization': None,
                'email': None,
                'phone': None,
                'fax': None,
                'street': None,
                'city': None,
                'state': None,
                'postal_code': None,
                'country': None
            },
            'admin': {
                'name': None,
                'organization': None,
                'email': None,
                'phone': None,
                'fax': None,
                'street': None,
                'city': None,
                'state': None,
                'postal_code': None,
                'country': None
            },
            'tech': {
                'name': None,
                'organization': None,
                'email': None,
                'phone': None,
                'fax': None,
                'street': None,
                'city': None,
                'state': None,
                'postal_code': None,
                'country': None
            },
            'registrar': None,
            'creation_date': None,
            'update_date': None,
            'expiration_date': None,
            'name_servers': [],
            'domain_status': [],
            'ip_addresses': [],
            'mx_records': []
        }

        # Get WHOIS information
        try:
            self.log.info(f"Getting WHOIS information for {domain}")
            w = whois.whois(domain)
            self.log.debug(f"Raw WHOIS data: {w}")

            # Convert data to a dictionary for easier handling
            whois_dict = {}
            for key, value in w.items():
                if value is not None:
                    whois_dict[key.lower()] = value

            # Process standard fields
            if 'registrar' in whois_dict:
                domain_info['registrar'] = whois_dict['registrar']

            # Process dates
            for date_field, target_field in [
                ('creation_date', 'creation_date'),
                ('updated_date', 'update_date'),
                ('expiration_date', 'expiration_date')
            ]:
                if date_field in whois_dict:
                    value = whois_dict[date_field]
                    if isinstance(value, list) and len(value) > 0:
                        domain_info[target_field] = value[0]
                    else:
                        domain_info[target_field] = value

            # Process name servers
            if 'name_servers' in whois_dict:
                ns_list = whois_dict['name_servers']
                if isinstance(ns_list, list):
                    domain_info['name_servers'] = ns_list
                elif ns_list:
                    domain_info['name_servers'] = [ns_list]

            # Process domain status
            if 'status' in whois_dict:
                status_list = whois_dict['status']
                if isinstance(status_list, list):
                    domain_info['domain_status'] = status_list
                elif status_list:
                    domain_info['domain_status'] = [status_list]

            # Process contact information directly from dict keys
            contact_mappings = {
                'registrant': {
                    'name': ['registrant_name', 'registrant'],
                    'organization': ['registrant_organization', 'org', 'organization'],
                    'email': ['registrant_email', 'email'],
                    'phone': ['registrant_phone', 'phone'],
                    'fax': ['registrant_fax', 'fax'],
                    'street': ['registrant_street', 'address', 'street'],
                    'city': ['registrant_city', 'city'],
                    'state': ['registrant_state_province', 'state', 'province'],
                    'postal_code': ['registrant_postal_code', 'postal_code', 'zip'],
                    'country': ['registrant_country', 'country']
                },
                'admin': {
                    'name': ['admin_name', 'administrative_name'],
                    'organization': ['admin_organization', 'administrative_organization'],
                    'email': ['admin_email', 'administrative_email'],
                    'phone': ['admin_phone', 'administrative_phone'],
                    'fax': ['admin_fax', 'administrative_fax'],
                    'street': ['admin_street', 'administrative_street', 'administrative_address'],
                    'city': ['admin_city', 'administrative_city'],
                    'state': ['admin_state_province', 'administrative_state_province', 'administrative_state'],
                    'postal_code': ['admin_postal_code', 'administrative_postal_code', 'administrative_zip'],
                    'country': ['admin_country', 'administrative_country']
                },
                'tech': {
                    'name': ['tech_name', 'technical_name'],
                    'organization': ['tech_organization', 'technical_organization'],
                    'email': ['tech_email', 'technical_email'],
                    'phone': ['tech_phone', 'technical_phone'],
                    'fax': ['tech_fax', 'technical_fax'],
                    'street': ['tech_street', 'technical_street', 'technical_address'],
                    'city': ['tech_city', 'technical_city'],
                    'state': ['tech_state_province', 'technical_state_province', 'technical_state'],
                    'postal_code': ['tech_postal_code', 'technical_postal_code', 'technical_zip'],
                    'country': ['tech_country', 'technical_country']
                }
            }

            # Process contact information with improved mapping
            for contact_type, fields in contact_mappings.items():
                for field, key_options in fields.items():
                    for key in key_options:
                        if key.lower() in whois_dict:
                            domain_info[contact_type][field] = whois_dict[key.lower()]
                            break

            # Process raw text data using regex if available
            if hasattr(w, 'text') and w.text:
                whois_text = w.text.lower()
                self.log.debug(f"Processing raw WHOIS text: {whois_text[:200]}...")  # Log first 200 chars

                # Process contact information using regex for each contact type
                for contact_type in ['registrant', 'admin', 'tech']:
                    for field in domain_info[contact_type].keys():
                        # Only try to extract data if it's not already set
                        if not domain_info[contact_type][field]:
                            # Try different pattern formats
                            patterns = [
                                rf"{contact_type}\s+{field}:\s*([^\n]+)",
                                rf"{contact_type} {field}:\s*([^\n]+)",
                                rf"{contact_type}-{field}:\s*([^\n]+)"
                            ]

                            for pattern in patterns:
                                match = re.search(pattern, whois_text)
                                if match:
                                    domain_info[contact_type][field] = match.group(1).strip()
                                    break

                # Try to extract registrar info if not already set
                if not domain_info['registrar']:
                    registrar_match = re.search(r"registrar:\s*([^\n]+)", whois_text)
                    if registrar_match:
                        domain_info['registrar'] = registrar_match.group(1).strip()

                # Try to extract name servers if not already set
                if not domain_info['name_servers']:
                    ns_matches = re.findall(r"name server:\s*([^\n]+)", whois_text)
                    if ns_matches:
                        domain_info['name_servers'] = [ns.strip() for ns in ns_matches]
        except Exception as e:
            self.log.error(f"Error getting WHOIS information for {domain}: {e}")
            self.log.debug("WHOIS traceback", exc_info=True)

        # Get DNS A records
        try:
            self.log.info(f"Getting DNS A records for {domain}")
            # First try to get all A records
            answers = dns_resolve(domain, 'A')
            for answer in answers:
                ip = answer.to_text()
                domain_info['ip_addresses'].append(ip)

                # Get additional IP information
                self._get_ip_info(ip, domain)

            # Also check www. subdomain
            try:
                www_domain = f"www.{domain}"
                www_answers = dns_resolve(www_domain, 'A')
                for answer in www_answers:
                    ip = answer.to_text()
                    if ip not in domain_info['ip_addresses']:
                        domain_info['ip_addresses'].append(ip)
                        self._get_ip_info(ip, domain)
            except Exception as www_e:
                self.log.debug(f"Error resolving www.{domain}: {str(www_e)}")
        except Exception as dns_e:
            self.log.error(f"Error resolving DNS A records for {domain}: {str(dns_e)}")

        # Get MX records
        try:
            self.log.info(f"Getting DNS MX records for {domain}")
            mx_records = dns_resolve(domain, 'MX')
            for mx in mx_records:
                domain_info['mx_records'].append(f"{mx.preference} {mx.exchange}")
        except Exception as mx_e:
            self.log.debug(f"Error resolving MX records for {domain}: {str(mx_e)}")

        # Log the collected information
        self.log.info(f"Completed domain info collection for {domain}")

        return domain_info

    def _get_ip_info(self, ip, associated_domain=None):
        """Get detailed information about an IP address"""
        if ip in self.ip_info:
            if associated_domain:
                self.ip_info[ip]['associated_domains'].add(associated_domain)
            return self.ip_info[ip]

        ip_data = {
            'cidr': None,
            'asn': None,
            'organization': None,
            'country': None,
            'associated_domains': set(),
            'reverse_dns': None
        }
        if associated_domain:
            ip_data['associated_domains'].add(associated_domain)

        try:
            results = IPWhois(ip).lookup_rdap(depth=0)
            if results:
                network = results.get('network') or {}
                ip_data['cidr'] = network.get('cidr')
                ip_data['country'] = network.get('country')
                ip_data['asn'] = results.get('asn')
                ip_data['organization'] = results.get('asn_description')
        except Exception as e:
            self.log.warning(f"Error getting WHOIS information for IP {ip}: {e}")

        try:
            ip_data['reverse_dns'] = socket.gethostbyaddr(ip)[0]
        except (socket.herror, socket.gaierror, OSError):
            pass

        self.ip_info[ip] = ip_data
        return ip_data

    # ------------------------------------------------------------------
    # Report
    # ------------------------------------------------------------------

    @staticmethod
    def _fmt(value):
        """Display form of a value (lists joined, datetimes formatted), HTML-escaped."""
        if isinstance(value, (list, tuple, set)):
            return esc(", ".join(Sidikjari._fmt_raw(v) for v in value))
        return esc(Sidikjari._fmt_raw(value))

    @staticmethod
    def _fmt_raw(value):
        if isinstance(value, datetime):
            return value.strftime('%Y-%m-%d %H:%M:%S')
        if isinstance(value, (dict, list)):
            return json.dumps(value, default=str, ensure_ascii=False)
        return "" if value is None else str(value)

    def _write_kv_rows(self, f, rows, table_class=None):
        cls = f" class='{table_class}'" if table_class else ""
        f.write(f"<table{cls}>")
        for label, value in rows:
            f.write(f"<tr><td class='key-column'>{esc(label)}</td><td class='value-column'>{self._fmt(value)}</td></tr>")
        f.write("</table>")

    def _write_list(self, f, heading, items):
        if not items:
            return
        f.write(f"<h4>{esc(heading)}</h4><ul>")
        for item in sorted(items, key=lambda v: str(v).lower()):
            f.write(f"<li>{esc(item)}</li>")
        f.write("</ul>")

    def _report_background_css(self):
        """Optional local background image (assets/report_background.jpg or .png), embedded."""
        for name, mime in (("report_background.jpg", "image/jpeg"), ("report_background.png", "image/png")):
            if os.path.exists(os.path.join(ASSETS_DIR, name)):
                uri = asset_data_uri(name, mime=mime)
                return (f"background-image: url('{uri}'); background-attachment: fixed; "
                        "background-size: contain; background-repeat: no-repeat; background-position: center;")
        return ""

    def _generate_html_report(self, report_path, target_domain, domain_info=None):
        """Write the HTML report. Every dynamic value is escaped; no external scripts are loaded."""
        documents_by_type = defaultdict(list)
        for file_path, metadata in self.document_metadata.items():
            family = FILE_TYPES.get(metadata['file_type'], (None, 'Other Files'))[1]
            documents_by_type[family].append((file_path, metadata))

        temp_path = report_path + ".tmp"
        try:
            with open(temp_path, 'w', encoding='utf-8') as f:
                f.write("""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="referrer" content="no-referrer">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Sidikjari Metadata Analysis Report</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            margin: 20px;
            background-color: #ffffff;
            position: relative;
            """ + self._report_background_css() + """
        }
        body::before {
            content: "";
            position: fixed;
            top: 0; left: 0; width: 100%; height: 100%;
            background-color: rgba(255, 255, 255, 0.8);
            z-index: -1;
        }
        h1 { color: #2c3e50; }
        h2 { color: #3498db; margin-top: 30px; }
        h3 { color: #2980b9; }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background-color: rgba(255, 255, 255, 0.9);
            padding: 20px;
            border-radius: 10px;
            box-shadow: 0 0 10px rgba(0,0,0,0.1);
        }
        .section { margin-bottom: 30px; padding: 20px; border: 1px solid #ddd; border-radius: 5px; background-color: #ffffff; }
        .metadata-item { margin-bottom: 20px; padding: 10px; background-color: #f9f9f9; border-radius: 5px; }
        table { width: 100%; border-collapse: collapse; margin-bottom: 20px; }
        th, td { padding: 8px; text-align: left; border-bottom: 1px solid #ddd; vertical-align: top; }
        th { background-color: #f2f2f2; }
        .footer { margin-top: 50px; text-align: center; font-size: 12px; color: #7f8c8d; }
        .metadata-table { font-size: 12px; }
        .key-column { width: 40%; font-weight: bold; }
        .value-column { width: 60%; word-break: break-word; white-space: pre-wrap; }
        .collapsible {
            background-color: #3498db;
            color: white;
            cursor: pointer;
            padding: 12px;
            width: 100%;
            border: none;
            text-align: left;
            outline: none;
            font-size: 16px;
            font-weight: bold;
            border-radius: 5px 5px 0 0;
            margin-top: 20px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        .active, .collapsible:hover { background-color: #2980b9; }
        .document-type-content {
            padding: 0 18px;
            max-height: 0;
            overflow: hidden;
            transition: max-height 0.3s ease-out;
            background-color: #f9f9f9;
            border-radius: 0 0 5px 5px;
            border: 1px solid #ddd;
            border-top: none;
        }
        .document-count {
            background-color: white;
            color: #3498db;
            border-radius: 50%;
            padding: 2px 8px;
            font-size: 14px;
        }
        .collapsible:after { content: '\\02795'; font-size: 13px; color: white; margin-left: 5px; }
        .active:after { content: "\\2796"; }
    </style>
    <script>
        document.addEventListener('DOMContentLoaded', function() {
            var coll = document.getElementsByClassName("collapsible");
            for (var i = 0; i < coll.length; i++) {
                coll[i].addEventListener("click", function() {
                    this.classList.toggle("active");
                    var content = this.nextElementSibling;
                    if (content.style.maxHeight) {
                        content.style.maxHeight = null;
                    } else {
                        content.style.maxHeight = content.scrollHeight + "px";
                    }
                });
            }
            if (coll.length > 0) { coll[0].click(); }
            document.querySelectorAll('img.zoomable').forEach(function(img) {
                img.addEventListener('click', function() {
                    var full = this.style.maxWidth === 'none';
                    this.style.maxWidth = full ? '100%' : 'none';
                    this.style.cursor = full ? 'zoom-in' : 'zoom-out';
                });
            });
        });
    </script>
</head>
<body>
    <div class="container">
        <h1>Sidikjari Metadata Analysis Report</h1>
""")
                target_label = self.target_url if self.target_url else self.input_dir
                f.write(f"<p><strong>Target:</strong> {esc(target_label)}</p>")
                f.write(f"<p><strong>Generated:</strong> {esc(datetime.now().strftime('%Y-%m-%d %H:%M:%S'))} "
                        f"&middot; Sidikjari {esc(get_version())}</p>")

                self._generate_findings_summary(f)

                if self.target_url:
                    self._generate_screenshot_section(f, self.target_url)
                    if self.form_data:
                        self._generate_form_screenshots_section(f)

                if target_domain:
                    self._generate_domain_section(f, target_domain, domain_info)

                self._generate_gps_map_section(f)
                self._generate_relationship_graph(f)
                self._generate_document_section(f, documents_by_type)

                f.write("""
        <div class="footer">
            <p>Report generated by Sidikjari - Metadata Extraction Tool</p>
            <p>Red Cell Security, LLC - www.redcellsecurity.org</p>
        </div>
    </div>
</body>
</html>""")
            os.replace(temp_path, report_path)
            return True
        except Exception:
            self.log.exception("Error generating HTML report")
            if os.path.exists(temp_path):
                os.remove(temp_path)
            return False

    def _generate_findings_summary(self, f):
        """Consolidated list of everything discovered across all documents."""
        global_sections = [(label, self.findings.get(key)) for key, label in GLOBAL_FINDINGS.items()]
        if not any((self.users, self.emails, self.software, self.paths, self.internal_domains, self.ip_addresses)) \
                and not any(items for _, items in global_sections):
            return
        f.write("<div class='section'><h2>DISCOVERED INFORMATION</h2>")
        for heading, items in [("Users / Authors", self.users),
                               ("Email Addresses", self.emails),
                               ("Software", self.software),
                               ("File Paths", self.paths),
                               ("Domains", self.internal_domains),
                               ("IP Addresses", self.ip_addresses)] + global_sections:
            if items:
                f.write(f'<button class="collapsible">{esc(heading)} <span class="document-count">{len(items)}</span></button>')
                f.write('<div class="document-type-content"><ul>')
                for item in sorted(items, key=lambda v: str(v).lower()):
                    extra = ""
                    if heading == "Domains":
                        ips = (self.domain_data.get(item) or {}).get('ips') if self.domain_data else None
                        if ips:
                            extra = f" &rarr; {esc(', '.join(sorted(ips)))}"
                    f.write(f"<li>{esc(item)}{extra}</li>")
                f.write("</ul></div>")
        f.write("</div>")

    def _generate_domain_section(self, f, target_domain, domain_info):
        f.write("<div class='section'>")
        f.write("<h2>DOMAIN INFORMATION</h2>")
        f.write(f"<p><strong>Domain:</strong> {esc(target_domain)}</p>")
        if not domain_info:
            f.write("<p>No WHOIS information could be retrieved for this domain.</p></div>")
            if self.target_url:
                self._generate_ssl_certificate_section(f, self.target_url, None)
            return
        if domain_info.get('is_ip'):
            f.write("<p>Target is an IP address; WHOIS and DNS domain lookups were skipped.</p></div>")
            if self.target_url:
                self._generate_ssl_certificate_section(f, self.target_url, domain_info)
            ip = domain_info['ip_addresses'][0]
            ip_data = self.ip_info.get(ip)
            if ip_data:
                f.write(f"<div class='section'><h2>IP ADDRESS INFORMATION</h2><h3>{esc(ip)}</h3>")
                self._write_kv_rows(f, [(k, v) for k, v in (('IP CIDR', ip_data.get('cidr')), ('Origin AS', ip_data.get('asn')),
                                        ('Organization', ip_data.get('organization')), ('Country', ip_data.get('country')),
                                        ('Reverse DNS', ip_data.get('reverse_dns'))) if v] or [('Details', 'None available')])
                f.write("</div>")
            return

        contact_fields = [('name', 'Name'), ('organization', 'Organization'), ('email', 'Email'),
                          ('phone', 'Phone'), ('fax', 'Fax'), ('street', 'Street'), ('city', 'City'),
                          ('state', 'State/Province'), ('postal_code', 'Postal Code'), ('country', 'Country')]
        for contact_type, heading in (('registrant', 'Registrant'), ('admin', 'Admin'), ('tech', 'Tech')):
            f.write(f"<h3>{heading} Information</h3>")
            contact = domain_info.get(contact_type) or {}
            rows = [(label, contact.get(field)) for field, label in contact_fields if contact.get(field)]
            if rows:
                self._write_kv_rows(f, rows)
            else:
                f.write(f"<table><tr><td colspan='2'>No {heading.lower()} information available</td></tr></table>")

        f.write("<h3>Domain Details</h3>")
        rows = [(label, domain_info.get(key)) for key, label in (
            ('registrar', 'Registrar'), ('creation_date', 'Creation Date'),
            ('update_date', 'Updated Date'), ('expiration_date', 'Expiration Date')) if domain_info.get(key)]
        if rows:
            self._write_kv_rows(f, rows)
        else:
            f.write("<table><tr><td colspan='2'>No domain details available</td></tr></table>")

        self._write_list(f, "Domain Status", domain_info.get('domain_status'))
        self._write_list(f, "Name Servers", domain_info.get('name_servers'))
        self._write_list(f, "MX Records", domain_info.get('mx_records'))
        f.write("</div>")

        if self.target_url:
            self._generate_ssl_certificate_section(f, self.target_url, domain_info)

        if domain_info.get('ip_addresses'):
            f.write("<div class='section'><h2>IP ADDRESS INFORMATION</h2>")
            for ip in domain_info['ip_addresses']:
                f.write(f"<h3>{esc(target_domain)} &rarr; {esc(ip)}</h3>")
                ip_data = self.ip_info.get(ip)
                if not ip_data:
                    f.write("<table><tr><td colspan='2'>No detailed IP information available</td></tr></table>")
                    continue
                asn = ip_data.get('asn')
                if asn and ip_data.get('organization'):
                    asn = f"{asn} ({ip_data['organization']})"
                rows = [(label, value) for label, value in (
                    ('IP CIDR', ip_data.get('cidr')), ('Origin AS', asn),
                    ('Country', ip_data.get('country')), ('Reverse DNS', ip_data.get('reverse_dns'))) if value]
                self._write_kv_rows(f, rows or [('Details', 'None available')])
            f.write("</div>")

    def _generate_document_section(self, f, documents_by_type):
        f.write("<div class='section'>")
        f.write("<h2>DOCUMENT METADATA INFORMATION</h2>")
        if not self.document_metadata:
            f.write("<p>No document metadata found.</p></div>")
            return

        for file_type in sorted(documents_by_type, key=lambda x: (-len(documents_by_type[x]), x)):
            documents = sorted(documents_by_type[file_type], key=lambda item: item[1]['filename'].lower())
            display_name = file_type
            f.write(f'<button class="collapsible">{esc(display_name)} <span class="document-count">{len(documents)}</span></button>')
            f.write('<div class="document-type-content">')

            for file_path, metadata in documents:
                f.write("<div class='metadata-item'>")
                f.write(f"<h3>{esc(metadata['filename'])}</h3>")
                rows = []
                if metadata.get('source_url'):
                    url = metadata['source_url']
                    f.write(f"<p>Source: <a href='{safe_href(url)}' target='_blank' rel='noopener noreferrer'>{esc(url)}</a></p>")
                rows.append(('File Type', metadata['file_type'].upper()))
                if metadata.get('container'):
                    rows.append(('Extracted From', metadata['container']))
                rows.append(('File Size', f"{metadata['file_size']} bytes"))
                for key, label in (('title', 'Title'), ('subject', 'Subject'), ('company', 'Company'),
                                   ('creation_date', 'Creation Date'), ('modification_date', 'Modification Date'),
                                   ('server_last_modified', 'Server Last-Modified')):
                    if metadata.get(key):
                        rows.append((label, metadata[key]))
                self._write_kv_rows(f, rows)

                self._write_list(f, "Authors/Users", metadata.get('authors'))
                self._write_list(f, "Software Used", metadata.get('software'))
                self._write_list(f, "Emails Found in Document", metadata.get('found_emails'))
                self._write_list(f, "URLs Found in Document", metadata.get('found_urls'))
                self._write_list(f, "Domains Found in Document", metadata.get('found_hostnames'))
                self._write_list(f, "Paths Found in Document", metadata.get('found_paths'))
                self._write_list(f, "IP Addresses Found in Document", metadata.get('found_ip_addresses'))

                for category in sorted(metadata.get('findings') or {}, key=lambda c: FINDING_LABELS.get(c, c)):
                    value = metadata['findings'][category]
                    label = FINDING_LABELS.get(category, category.replace('_', ' ').title())
                    if isinstance(value, dict):
                        f.write(f"<h4>{esc(label)}</h4>")
                        self._write_kv_rows(f, sorted(value.items()), table_class='metadata-table')
                    else:
                        self._write_list(f, label, value)

                gps_data = metadata.get('gps_data')
                if gps_data:
                    f.write("<h4>GPS Coordinates</h4>")
                    self._write_kv_rows(f, [(label, gps_data[key]) for key, label in
                                            (('lat', 'Latitude'), ('lon', 'Longitude'), ('alt', 'Altitude'))
                                            if key in gps_data])

                if metadata.get('device_info'):
                    f.write("<h4>Device Information</h4>")
                    self._write_kv_rows(f, list(metadata['device_info'].items()))

                f.write("<h4>All Metadata Fields</h4>")
                all_md = metadata.get('all_metadata') or {}
                rows = [(key, all_md[key]) for key in sorted(all_md) if all_md[key] is not None]
                if rows:
                    self._write_kv_rows(f, rows, table_class='metadata-table')
                else:
                    f.write("<table><tr><td colspan='2'>No detailed metadata available</td></tr></table>")
                f.write("</div>")
            f.write("</div>")
        f.write("</div>")

    def _get_ssl_certificate_info(self, target_url):
        """Get TLS certificate details. Falls back to an unverified handshake so that
        self-signed, expired and mismatched certificates are still reported."""
        parsed_url = urlparse(target_url if '://' in target_url else f'https://{target_url}')
        hostname = parsed_url.hostname
        if not hostname:
            return None
        # An explicit port only applies to https:// targets; for http:// check 443 on the same host
        port = parsed_url.port if parsed_url.scheme == 'https' and parsed_url.port else 443
        self.log.info(f"Getting SSL certificate information for {hostname}:{port}")

        def handshake(verify):
            context = ssl.create_default_context()
            if not verify:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    return ssock.getpeercert(binary_form=True), ssock.cipher(), ssock.version()

        verification_error = None
        try:
            der, cipher, protocol = handshake(True)
        except ssl.SSLCertVerificationError as e:
            verification_error = e.verify_message or str(e)
            try:
                der, cipher, protocol = handshake(False)
            except (OSError, ssl.SSLError) as e2:
                self.log.warning(f"No TLS certificate retrieved from {hostname}:{port}: {e2}")
                return None
        except (OSError, ssl.SSLError) as e:
            self.log.warning(f"No TLS certificate retrieved from {hostname}:{port}: {e}")
            return None

        try:
            from cryptography import x509
            from cryptography.x509.oid import ExtensionOID
            from cryptography.hazmat.primitives import hashes
            cert = x509.load_der_x509_certificate(der)
        except Exception as e:
            self.log.error(f"Could not parse certificate for {hostname}: {e}")
            return None

        def name_dict(name):
            out = {}
            for attr in name:
                key = attr.oid._name if attr.oid._name != 'Unknown OID' else attr.oid.dotted_string
                out[key] = attr.value
            return out

        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        now = datetime.now(timezone.utc)

        cert_info = {
            'subject': name_dict(cert.subject),
            'issuer': name_dict(cert.issuer),
            'version': cert.version.name,
            'serialNumber': format(cert.serial_number, 'X'),
            'signatureAlgorithm': cert.signature_algorithm_oid._name,
            'sha256Fingerprint': cert.fingerprint(hashes.SHA256()).hex(':').upper(),
            'valid_from': not_before.strftime('%Y-%m-%d %H:%M:%S UTC'),
            'valid_until': not_after.strftime('%Y-%m-%d %H:%M:%S UTC'),
            'is_valid': not_before <= now <= not_after,
            'days_remaining': (not_after - now).days,
            'alt_names': [],
            'verification_error': verification_error,
        }
        cert_info['subject_str'] = ', '.join(f"{k}={v}" for k, v in cert_info['subject'].items())
        cert_info['issuer_str'] = ', '.join(f"{k}={v}" for k, v in cert_info['issuer'].items())

        try:
            public_key = cert.public_key()
            cert_info['publicKey'] = f"{type(public_key).__name__.replace('_', '')} {getattr(public_key, 'key_size', '')}".strip()
            key_size = getattr(public_key, 'key_size', None)
        except Exception:
            key_size = None

        try:
            san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            cert_info['alt_names'] = san.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            pass

        if cipher:
            cert_info['cipher'] = cipher[0]
            cert_info['secret_bits'] = cipher[2]
        cert_info['protocol'] = protocol or (cipher[1] if cipher else None)

        issues = []
        assessment = 'Strong'
        if verification_error:
            issues.append(f'Certificate verification failed: {verification_error}')
            assessment = 'Weak'
        if not cert_info['is_valid']:
            issues.append('Certificate is outside its validity period')
            assessment = 'Weak'
        elif cert_info['days_remaining'] < 30:
            issues.append(f"Certificate expires soon ({cert_info['days_remaining']} days remaining)")
            if assessment == 'Strong':
                assessment = 'Warning'
        if cert.subject == cert.issuer:
            issues.append('Self-signed certificate')
            assessment = 'Weak'
        if cert_info['protocol'] in ('SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1'):
            issues.append(f"Weak protocol: {cert_info['protocol']}")
            assessment = 'Weak'
        if 'sha1' in (cert_info['signatureAlgorithm'] or '').lower() or 'md5' in (cert_info['signatureAlgorithm'] or '').lower():
            issues.append(f"Weak signature algorithm: {cert_info['signatureAlgorithm']}")
            assessment = 'Weak'
        if key_size and 'RSA' in cert_info.get('publicKey', '') and key_size < 2048:
            issues.append(f'Weak RSA key size: {key_size} bits')
            assessment = 'Weak'
        cert_info['security_assessment'] = assessment
        cert_info['security_issues'] = issues

        self.log.info(f"Retrieved SSL certificate information for {hostname}")
        return cert_info

    def _generate_ssl_certificate_section(self, f, target_url, domain_info):
        """Generate a section with SSL certificate information in the HTML report"""
        cert_info = self._get_ssl_certificate_info(target_url)
        if not cert_info:
            return

        security_color = {'Strong': '#48BB78', 'Warning': '#ECC94B', 'Weak': '#F56565'}
        f.write("<div class='section'><h2>SSL CERTIFICATE INFORMATION</h2>")
        f.write(f"""
            <div style="margin-bottom: 20px;">
                <div style="display: inline-block; padding: 8px 16px; background-color: {security_color.get(cert_info['security_assessment'], '#718096')};
                     color: white; border-radius: 20px; font-weight: bold;">
                    Certificate Security: {esc(cert_info['security_assessment'])}
                </div>
            </div>
            """)

        issuer = f"{cert_info['issuer'].get('organizationName', 'N/A')} {cert_info['issuer'].get('commonName', '')}".strip()
        rows = [('Common Name', cert_info['subject'].get('commonName', 'N/A')),
                ('Issuer', issuer),
                ('Valid From', cert_info['valid_from']),
                ('Valid Until', f"{cert_info['valid_until']} ({cert_info['days_remaining']} days remaining)")]
        for key, label in (('protocol', 'Protocol'), ('cipher', 'Cipher'), ('publicKey', 'Public Key'),
                           ('signatureAlgorithm', 'Signature Algorithm')):
            if cert_info.get(key):
                rows.append((label, cert_info[key]))
        self._write_kv_rows(f, rows)

        if cert_info['security_issues']:
            f.write("<h3>Security Issues</h3>")
            self._write_list(f, "", cert_info['security_issues'])

        if cert_info['alt_names']:
            f.write("<h3>Subject Alternative Names</h3>")
            f.write("<div style='max-height: 200px; overflow-y: auto; margin-bottom: 20px; padding: 10px; background-color: #f9f9f9; border-radius: 5px;'>")
            f.write("<div style='column-count: 2; column-gap: 20px;'>" if len(cert_info['alt_names']) > 5 else "<div>")
            for name in cert_info['alt_names']:
                f.write(f"<div style='margin-bottom: 5px;'>{esc(name)}</div>")
            f.write("</div></div>")

        f.write('<button class="collapsible">View Full Certificate Details</button><div class="document-type-content">')
        flattened = self._flatten_metadata(cert_info)
        rows = [(key, flattened[key]) for key in sorted(flattened)
                if key not in ('security_issues', 'alt_names') and flattened[key] is not None]
        self._write_kv_rows(f, rows, table_class='metadata-table')
        f.write("</div></div>")

    @staticmethod
    def _image_data_uri(path):
        """Embed a screenshot so the report is a single self-contained file."""
        import base64
        try:
            with open(path, "rb") as fh:
                return "data:image/png;base64," + base64.b64encode(fh.read()).decode("ascii")
        except OSError:
            return None

    def _generate_screenshot_section(self, f, target_url):
        """Generate a section with a screenshot of the website"""
        screenshot_path = getattr(self, "landing_screenshot", None)
        if not screenshot_path or not os.path.exists(screenshot_path):
            return
        src = self._image_data_uri(screenshot_path)
        if not src:
            return
        capture_time = datetime.fromtimestamp(os.path.getmtime(screenshot_path))
        f.write("<div class='section'><h2>WEBSITE SCREENSHOT</h2>")
        f.write(f"<p>Screenshot captured on: {esc(capture_time.strftime('%Y-%m-%d %H:%M:%S'))} "
                f"&middot; <span style='color:#7f8c8d'>click to toggle full size</span></p>")
        f.write(f"""
            <div style="text-align: center; margin: 20px 0; overflow: auto;">
                <img src="{src}" alt="Website Screenshot" class="zoomable" style="max-width: 100%; border: 1px solid #ddd; border-radius: 5px; box-shadow: 0 2px 5px rgba(0,0,0,0.1); cursor: zoom-in;" />
            </div>
            </div>""")

    def _generate_gps_map_section(self, f):
        """Interactive map of documents carrying GPS coordinates (Leaflet inlined)."""
        gps_locations = []
        for file_path, metadata in self.document_metadata.items():
            gps = metadata.get('gps_data') or {}
            lat, lon = gps.get('lat'), gps.get('lon')
            if isinstance(lat, (int, float)) and isinstance(lon, (int, float)):
                gps_locations.append({'lat': float(lat), 'lon': float(lon),
                                      'name': metadata['filename'], 'type': metadata['file_type']})
        if not gps_locations:
            return

        f.write("<div class='section'><h2>GPS COORDINATE MAP</h2>")
        f.write("<table><tr><th>File</th><th>Type</th><th>Latitude</th><th>Longitude</th></tr>")
        for loc in gps_locations:
            f.write(f"<tr data-lat='{loc['lat']}' data-lon='{loc['lon']}' class='location-row' style='cursor:pointer;'>"
                    f"<td>{esc(loc['name'])}</td><td>{esc(loc['type'])}</td>"
                    f"<td>{loc['lat']}</td><td>{loc['lon']}</td></tr>")
        f.write("</table>")

        if not self.map_tiles:
            f.write("<p><em>Map tiles disabled (--no-map-tiles); markers are drawn on a blank canvas.</em></p>")
        f.write("<div id='map' style='height: 500px; margin-top: 20px;'></div>")
        f.write("<style>" + read_asset("vendor", "leaflet", "leaflet.css") + "</style>")
        f.write("<script>" + read_asset("vendor", "leaflet", "leaflet.js") + "</script>")
        icon_uri = asset_data_uri("vendor", "leaflet", "images", "marker-icon.png")
        icon2x_uri = asset_data_uri("vendor", "leaflet", "images", "marker-icon-2x.png")
        shadow_uri = asset_data_uri("vendor", "leaflet", "images", "marker-shadow.png")
        f.write("<script>\ndocument.addEventListener('DOMContentLoaded', function() {\n")
        f.write(f"    const locations = {json_for_script(gps_locations)};\n")
        f.write(f"    const useTiles = {json_for_script(bool(self.map_tiles))};\n")
        f.write(f"    const icon = L.icon({json_for_script({'iconUrl': icon_uri, 'iconRetinaUrl': icon2x_uri, 'shadowUrl': shadow_uri, 'iconSize': [25, 41], 'iconAnchor': [12, 41], 'popupAnchor': [1, -34], 'shadowSize': [41, 41]})});\n")
        f.write("""
    const map = L.map('map');
    if (useTiles) {
        L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
            attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
        }).addTo(map);
    }
    const markers = locations.map(function(loc) {
        const popup = document.createElement('div');
        const title = document.createElement('b');
        title.textContent = loc.name;
        popup.append(title, document.createElement('br'),
                     document.createTextNode('Type: ' + loc.type), document.createElement('br'),
                     document.createTextNode('Coordinates: ' + loc.lat + ', ' + loc.lon));
        return L.marker([loc.lat, loc.lon], {icon: icon}).addTo(map).bindPopup(popup);
    });
    if (markers.length > 0) {
        map.fitBounds(L.featureGroup(markers).getBounds().pad(0.1), {maxZoom: 15});
    } else {
        map.setView([0, 0], 2);
    }
    document.querySelectorAll('.location-row').forEach(function(row) {
        row.addEventListener('click', function() {
            const lat = parseFloat(this.getAttribute('data-lat'));
            const lon = parseFloat(this.getAttribute('data-lon'));
            map.setView([lat, lon], 15);
            markers.forEach(function(marker) {
                const ll = marker.getLatLng();
                if (ll.lat === lat && ll.lng === lon) { marker.openPopup(); }
            });
        });
    });
});
</script>
</div>""")

    def _generate_relationship_graph(self, f):
        """Interactive graph of users, emails, domains and IPs (d3 inlined)."""
        if not self.users and not self.emails and not self.internal_domains:
            return

        nodes = []
        links = []
        node_ids = set()
        link_keys = set()

        def add_node(node_id, label, node_type):
            if node_id not in node_ids:
                node_ids.add(node_id)
                nodes.append({"id": node_id, "label": label, "type": node_type})
            return node_id

        def add_link(source, target, link_type):
            key = (source, target, link_type)
            if key not in link_keys:
                link_keys.add(key)
                links.append({"source": source, "target": target, "type": link_type})

        def is_user_like(value):
            return 0 < len(value) <= 40 and not value.startswith('/') and '\\' not in value

        system_emails = ['noreply', 'no-reply', 'donotreply', 'admin@', 'administrator',
                         'info@', 'support@', 'help@', 'contact@', 'webmaster@',
                         'postmaster@', 'hostmaster@', 'sales@', 'marketing@']

        users = sorted(u for u in self.users if is_user_like(u))
        for user in users:
            add_node(f"user:{user}", user, "user")

        for email in sorted(self.emails):
            if '@' not in email or any(pattern in email.lower() for pattern in system_emails):
                continue
            username, domain = email.rsplit('@', 1)
            if username.lower() in ('administrator', 'admin', 'support', 'info', 'contact'):
                continue
            email_id = add_node(f"email:{email}", email, "email")
            domain_id = add_node(f"domain:{domain}", domain, "domain")
            add_link(email_id, domain_id, "belongs_to")
            uname = username.lower()
            for user in users:
                ul = user.lower()
                if len(ul) < 3 or len(uname) < 3:
                    continue
                if ul in uname or uname in ul or self._calculate_similarity(ul, uname) > 0.7:
                    add_link(f"user:{user}", email_id, "owns")

        for domain in sorted(self.internal_domains):
            if len(domain) > 50:
                continue
            resolved = set((self.domain_data.get(domain) or {}).get('ips', ())) if self.domain_data else set()
            resolved |= {ip for ip, info in self.ip_info.items() if domain in info.get('associated_domains', ())}
            if not resolved and f"domain:{domain}" not in node_ids:
                continue
            domain_id = add_node(f"domain:{domain}", domain, "domain")
            for ip in sorted(resolved):
                add_link(domain_id, add_node(f"ip:{ip}", ip, "ip"), "resolves_to")

        if len(nodes) <= 1 or not links:
            return

        f.write("<div class='section'><h2>RELATIONSHIP GRAPH</h2>")
        f.write("<p>Interactive visualization of relationships between entities discovered in metadata.</p>")
        f.write("""
            <div style="margin-bottom: 15px;">
                <div style="margin-bottom: 10px;">
                    <strong>Filter by type:</strong>
                    <label><input type="checkbox" class="node-type" value="user" checked> Users</label>
                    <label><input type="checkbox" class="node-type" value="email" checked> Emails</label>
                    <label><input type="checkbox" class="node-type" value="domain" checked> Domains</label>
                    <label><input type="checkbox" class="node-type" value="ip" checked> IP Addresses</label>
                </div>
                <button id="reset-zoom" style="margin-right: 10px;">Reset Zoom</button>
                <input type="range" id="link-distance" min="30" max="300" value="100">
                <label for="link-distance">Link Distance</label>
            </div>
            <svg id="relationship-graph" width="100%" height="600" style="border: 1px solid #ccc; border-radius: 5px;"></svg>
            """)
        f.write("<script>" + read_asset("vendor", "d3", "d3.min.js") + "</script>")
        f.write("<script>\ndocument.addEventListener('DOMContentLoaded', function() {\n")
        f.write(f"    const nodes = {json_for_script(nodes)};\n")
        f.write(f"    const links = {json_for_script(links)};\n")
        f.write("""
    const colors = {user: "#4299E1", email: "#48BB78", domain: "#ED8936", ip: "#9F7AEA"};
    const sizes = {user: 8, email: 6, domain: 10, ip: 7};

    const svg = d3.select("#relationship-graph");
    const width = svg.node().getBoundingClientRect().width;
    const height = svg.node().getBoundingClientRect().height;
    const g = svg.append("g");
    const zoom = d3.zoom().scaleExtent([0.1, 4]).on("zoom", (event) => g.attr("transform", event.transform));
    svg.call(zoom);

    const simulation = d3.forceSimulation(nodes)
        .force("link", d3.forceLink(links).id(d => d.id).distance(100))
        .force("charge", d3.forceManyBody().strength(-200))
        .force("center", d3.forceCenter(width / 2, height / 2))
        .force("collision", d3.forceCollide().radius(d => sizes[d.type] * 2));

    const link = g.append("g").selectAll("line").data(links).join("line")
        .attr("stroke", "#999").attr("stroke-opacity", 0.6).attr("stroke-width", 1);

    const node = g.append("g").selectAll("circle").data(nodes).join("circle")
        .attr("r", d => sizes[d.type])
        .attr("fill", d => colors[d.type])
        .call(drag(simulation));
    node.append("title").text(d => `${d.label} (${d.type})`);

    const label = g.append("g").selectAll("text").data(nodes).join("text")
        .text(d => d.label)
        .attr("font-size", 8).attr("dx", 12).attr("dy", ".35em")
        .attr("pointer-events", "none");

    simulation.on("tick", () => {
        link.attr("x1", d => d.source.x).attr("y1", d => d.source.y)
            .attr("x2", d => d.target.x).attr("y2", d => d.target.y);
        node.attr("cx", d => d.x).attr("cy", d => d.y);
        label.attr("x", d => d.x).attr("y", d => d.y);
    });

    function drag(simulation) {
        return d3.drag()
            .on("start", event => {
                if (!event.active) simulation.alphaTarget(0.3).restart();
                event.subject.fx = event.subject.x; event.subject.fy = event.subject.y;
            })
            .on("drag", event => { event.subject.fx = event.x; event.subject.fy = event.y; })
            .on("end", event => {
                if (!event.active) simulation.alphaTarget(0);
                event.subject.fx = null; event.subject.fy = null;
            });
    }

    function visibleTypes() {
        const types = new Set();
        document.querySelectorAll('.node-type').forEach(cb => { if (cb.checked) types.add(cb.value); });
        return types;
    }

    document.querySelectorAll('.node-type').forEach(checkbox => {
        checkbox.addEventListener('change', function() {
            const visible = visibleTypes();
            node.style("display", d => visible.has(d.type) ? null : "none");
            label.style("display", d => visible.has(d.type) ? null : "none");
            link.style("display", d => (visible.has(d.source.type) && visible.has(d.target.type)) ? null : "none");
            simulation.alpha(0.3).restart();
        });
    });

    document.getElementById('reset-zoom').addEventListener('click', function() {
        svg.transition().duration(750).call(zoom.transform, d3.zoomIdentity);
    });

    document.getElementById('link-distance').addEventListener('input', function() {
        simulation.force("link").distance(parseInt(this.value, 10));
        simulation.alpha(0.3).restart();
    });
});
</script>
</div>""")

    def _calculate_similarity(self, str1, str2):
        """Calculate string similarity ratio for fuzzy matching"""
        from difflib import SequenceMatcher
        return SequenceMatcher(None, str1, str2).ratio()

    # ------------------------------------------------------------------
    # Structured results (read by the web console's run explorer)
    # ------------------------------------------------------------------

    ENTITY_FIELDS = (
        ('users', 'Users / Authors', 'authors'),
        ('emails', 'Email Addresses', 'found_emails'),
        ('software', 'Software', 'software'),
        ('paths', 'File Paths', 'found_paths'),
        ('domains', 'Domains', 'found_hostnames'),
        ('ips', 'IP Addresses', 'found_ip_addresses'),
        ('urls', 'URLs', 'found_urls'),
    )

    def write_results(self):
        """results.json: documents, every finding with the documents it came from, pages, forms
        and GPS points. metadata.json: full per-document metadata, loaded on demand."""
        run_dir = os.path.abspath(self.output_dir)

        def rel(path):
            if not path:
                return None
            path = os.path.abspath(path)
            return os.path.relpath(path, run_dir).replace(os.sep, '/') if path.startswith(run_dir + os.sep) else None

        def plain(value):
            if isinstance(value, (set, list, tuple)):
                return sorted((plain(v) for v in value), key=lambda v: str(v).lower())
            if isinstance(value, dict):
                return {str(k): plain(v) for k, v in value.items()}
            if isinstance(value, (str, int, float, bool)) or value is None:
                return value
            return str(value)

        with self._lock:
            records = sorted(self.document_metadata.items(), key=lambda kv: (kv[1]['filename'].lower(), kv[0]))
        doc_ids = {fp: f"d{i}" for i, (fp, _) in enumerate(records)}
        documents, metadata = [], {}
        index = {key: defaultdict(set) for key, _, _ in self.ENTITY_FIELDS}
        finding_index = defaultdict(lambda: defaultdict(set))
        gps = []
        for fp, rec in records:
            did = doc_ids[fp]
            findings = {}
            for category, value in (rec.get('findings') or {}).items():
                if isinstance(value, dict):
                    items = [f"{k}: {v}" for k, v in value.items()]
                    findings[category] = plain(value)
                else:
                    items = [str(v) for v in value]
                    findings[category] = plain(value)
                for item in items:
                    finding_index[category][item].add(did)
            for key, _, field in self.ENTITY_FIELDS:
                for value in rec.get(field) or ():
                    index[key][str(value)].add(did)
            if rec.get('gps_data'):
                gps.append({'doc': did, 'name': rec['filename'], **plain(rec['gps_data'])})
            documents.append({
                'id': did,
                'filename': rec['filename'],
                'type': rec['file_type'],
                'family': FILE_TYPES.get(rec['file_type'], (None, 'Other Files'))[1],
                'size': rec['file_size'],
                'source': rec.get('source_url') or (fp if self.input_dir else None),
                'container': rec.get('container'),
                'file': rel(fp),
                'title': plain(rec.get('title')), 'subject': plain(rec.get('subject')),
                'company': plain(rec.get('company')),
                'created': plain(rec.get('creation_date')), 'modified': plain(rec.get('modification_date')),
                'server_last_modified': rec.get('server_last_modified'),
                'authors': plain(rec.get('authors') or []), 'software': plain(rec.get('software') or []),
                'emails': plain(rec.get('found_emails') or []), 'urls': plain(rec.get('found_urls') or []),
                'paths': plain(rec.get('found_paths') or []), 'domains': plain(rec.get('found_hostnames') or []),
                'ips': plain(rec.get('found_ip_addresses') or []),
                'gps': plain(rec.get('gps_data')), 'device': plain(rec.get('device_info')),
                'findings': findings,
            })
            metadata[did] = plain(rec.get('all_metadata') or {})

        # values known globally but not tied to a document (e.g. IPs resolved from domains)
        for key, attr in (('users', 'users'), ('emails', 'emails'), ('software', 'software'), ('paths', 'paths'),
                          ('domains', 'internal_domains'), ('ips', 'ip_addresses')):
            for value in getattr(self, attr):
                index[key].setdefault(str(value), set())

        resolved = {d: sorted(info.get('ips', ())) for d, info in (self.domain_data or {}).items() if info.get('ips')}
        categories = []
        for key, label, _ in self.ENTITY_FIELDS:
            categories.append({'key': key, 'label': label, 'group': 'entities',
                               'items': [{'value': v, 'docs': sorted(ids, key=lambda x: int(x[1:])),
                                          **({'resolves': resolved[v]} if key == 'domains' and v in resolved else {})}
                                         for v, ids in sorted(index[key].items(), key=lambda kv: (-len(kv[1]), kv[0].lower()))]})
        by_name = defaultdict(set)
        for fp, rec in records:
            by_name[rec['filename']].add(doc_ids[fp])
        for key in GLOBAL_FINDINGS:   # roll-ups recorded without a document (e.g. files_with_macros)
            for value in self.findings.get(key, ()):
                if not any(str(value) in finding_index[k] for k in (key,)):
                    finding_index[key][str(value)].update(by_name.get(str(value), set()))
        for key in list(GLOBAL_FINDINGS) + sorted(k for k in finding_index if k not in GLOBAL_FINDINGS):
            if key not in finding_index:
                continue
            categories.append({'key': key, 'label': FINDING_LABELS.get(key, key.replace('_', ' ').title()),
                               'group': 'findings' if key in GLOBAL_FINDINGS else 'details',
                               'items': [{'value': v, 'docs': sorted(ids, key=lambda x: int(x[1:]))}
                                         for v, ids in sorted(finding_index[key].items(),
                                                              key=lambda kv: (-len(kv[1]), kv[0].lower()))]})
        if gps:
            categories.append({'key': 'gps', 'label': 'GPS Locations', 'group': 'findings',
                               'items': [{'value': f"{g['lat']:.6f}, {g['lon']:.6f}", 'lat': g['lat'], 'lon': g['lon'],
                                          'docs': [g['doc']]} for g in gps]})

        forms = [{'url': f['url'], 'title': f['title'], 'attributes': plain(f['attributes']),
                  'screenshot': rel(f.get('screenshot_path'))} for f in self.form_data]
        results = {
            'version': get_version(),
            'generated': datetime.now().isoformat(timespec='seconds'),
            'target': self.target_url or self.input_dir,
            'landing_screenshot': rel(self.landing_screenshot),
            'counts': self.summary_counts(),
            'categories': categories,
            'documents': documents,
            'pages': sorted(self.visited_urls),
            'document_urls': sorted(self.document_urls),
            'forms': forms,
        }
        for name, data in (('results.json', results), ('metadata.json', metadata)):
            path = os.path.join(self.output_dir, name)
            with open(path + '.tmp', 'w', encoding='utf-8') as fh:
                json.dump(data, fh, ensure_ascii=False, default=str)
            os.replace(path + '.tmp', path)

    def summary_counts(self):
        return {
            "pages_visited": len(self.visited_urls),
            "documents_found": len(self.document_urls),
            "documents_analyzed": len(self.file_paths),
            "forms": len(self.form_data),
            "users": len(self.users),
            "emails": len(self.emails),
            "software": len(self.software),
            "paths": len(self.paths),
            "domains": len(self.internal_domains),
            "ip_addresses": len(self.ip_addresses),
            **{key: len(self.findings.get(key, ())) for key in GLOBAL_FINDINGS if self.findings.get(key)},
        }

    def _write_run_meta(self, **updates):
        """Persist run.json in the run folder (read by the web interface)."""
        if not self.run_meta:
            run_path = os.path.abspath(self.output_dir)
            self.run_meta = {
                "tool": "Sidikjari",
                "version": get_version(),
                "client": self.client,
                "client_slug": os.path.basename(os.path.dirname(run_path)),
                "run": os.path.basename(run_path),
                "mode": "local" if self.input_dir else "url",
                "target": self.target_url or self.input_dir,
                "options": {
                    "depth": self.depth, "threads": self.threads, "time_delay": self.time_delay,
                    "user_agent": self.user_agent, "verify_tls": self.verify_tls,
                    "max_file_mb": round(self.max_file_bytes / (1024 * 1024), 2), "timeout": self.timeout,
                    "screenshot_timeout": self.screenshot_timeout, "map_tiles": self.map_tiles,
                    "file_types": describe_file_types(self.selected_file_types),
                },
            }
        self.run_meta.update(updates)
        path = os.path.join(self.output_dir, RUN_META_FILE)
        try:
            with open(path + ".tmp", "w", encoding="utf-8") as fh:
                json.dump(self.run_meta, fh, indent=2, default=str)
            os.replace(path + ".tmp", path)
        except OSError as e:
            self.log.warning(f"Could not write {RUN_META_FILE}: {e}")

    def run(self, print_summary=True):
        """Execute the full analysis. Returns the report path, or None."""
        self._write_run_meta(status="running", started=datetime.now().isoformat(timespec="seconds"))
        status, error, report_path = "failed", None, None
        try:
            self.log.info(f"{Fore.GREEN}Starting Sidikjari analysis on {self.target_url or self.input_dir}"
                          f"{f' for client {self.client}' if self.client else ''}{Style.RESET_ALL}")
            self.log.info(f"Results folder: {os.path.abspath(self.output_dir)}")
            self.crawl_website()
            self._checkpoint()
            self.download_documents()
            self._checkpoint()
            self.extract_all_metadata()
            self._checkpoint()
            if not self.make_report:
                status = "completed"
                self.log.info(f"{Fore.GREEN}Analysis complete (report generation skipped){Style.RESET_ALL}")
            else:
                report_path = self.generate_reports()
                if report_path:
                    status = "completed"
                    self.log.info(f"{Fore.GREEN}Analysis complete! Report available at: {report_path}{Style.RESET_ALL}")
                else:
                    self.log.error("Analysis finished but the report could not be generated; see the log for details")
        except ScanCancelled:
            status = "cancelled"
            self.log.warning("Run cancelled; partial results are in the run folder")
        except Exception as e:
            error = str(e)
            self.log.exception("Run failed")
        finally:
            self._shutdown_downloads()
            self.close()
            try:
                self.write_results()
            except Exception:
                self.log.exception("Could not write structured results")
            self._write_run_meta(status=status, error=error,
                                 finished=datetime.now().isoformat(timespec="seconds"),
                                 report=os.path.basename(report_path) if report_path else None,
                                 counts=self.summary_counts())
            self._close_log()
        if print_summary:
            self._print_summary()
        return report_path

    def _print_summary(self):
        """Print a summary of the findings"""
        from rich.table import Table as RichTable

        table = RichTable(title="Sidikjari Analysis Summary")
        table.add_column("Item")
        table.add_column("Count")
        table.add_row("Documents Analyzed", str(len(self.file_paths)))
        table.add_row("Users/Authors Discovered", str(len(self.users)))
        table.add_row("Email Addresses Discovered", str(len(self.emails)))
        table.add_row("Software Identified", str(len(self.software)))
        table.add_row("Paths Discovered", str(len(self.paths)))
        table.add_row("Domains Discovered", str(len(self.internal_domains)))
        table.add_row("IP Addresses Found", str(len(self.ip_addresses)))
        for key, label in GLOBAL_FINDINGS.items():
            if self.findings.get(key):
                table.add_row(label, str(len(self.findings[key])))
        console.print(table)


class LocalSidikjari(Sidikjari):
    """Version of Sidikjari that works with local files instead of crawling websites"""

    def __init__(self, input_dir, output_dir="output", threads=10, **kwargs):
        self.input_dir = os.path.abspath(input_dir)
        super().__init__(target_url=None, output_dir=output_dir, threads=threads, **kwargs)
        self.use_filesystem_dates = True

    def crawl_website(self):
        """Find local files instead of crawling websites"""
        self.log.info(f"{Fore.GREEN}Scanning directory: {self.input_dir}{Style.RESET_ALL}")
        self._find_local_documents()

    def download_documents(self):
        """No need to download documents as they're already local"""
        self.log.info(f"{Fore.GREEN}Found {len(self.file_paths)} local documents to analyze{Style.RESET_ALL}")

    def _find_local_documents(self):
        """Find all documents in the input directory (skipping our own output directory)"""
        run_dir = os.path.abspath(self.output_dir)
        output_base = os.path.dirname(os.path.dirname(run_dir))  # <output>/<client>/<run>
        excluded = {run_dir, output_base}
        for root, dirs, files in os.walk(self.input_dir):
            if self.cancel_event.is_set():
                return
            dirs[:] = [d for d in dirs if os.path.abspath(os.path.join(root, d)) not in excluded]
            for file in files:
                file_path = os.path.join(root, file)
                file_ext = os.path.splitext(file)[1].lower().lstrip('.')
                if file_ext in self.interesting_extensions and os.path.isfile(file_path):
                    self.file_paths.add(file_path)
                    self.log.info(f"Found document to analyze: {file_path} ({file_ext})")
        self.log.info(f"{Fore.GREEN}Found {len(self.file_paths)} documents{Style.RESET_ALL}")


def build_parser():
    parser = argparse.ArgumentParser(description="Sidikjari - Metadata extraction and analysis tool")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--url", "-u", help="Target URL to scan")
    source.add_argument("--local", "-l", help="Local directory of files to analyze (instead of URL)")
    source.add_argument("--web", action="store_true", help="Start the token-gated web interface instead of a scan")
    parser.add_argument("--client", "-c", help="Client identifier (required for scans); results go to <output>/<client>/<run>/")
    parser.add_argument("--output", "-o", default=DEFAULT_OUTPUT_DIR,
                        help=f"Base results directory (default: {DEFAULT_OUTPUT_DIR}, or $SIDIKJARI_OUTPUT)")
    parser.add_argument("--depth", "-d", type=int, default=2,
                        help="Crawl depth (0=homepage and the documents it links, 1=pages linked from it, etc.)")
    parser.add_argument("--threads", "-t", type=int, default=10, help="Number of worker threads")
    parser.add_argument("--time-delay", type=float, default=0.0,
                        help="Minimum delay in seconds between web requests across all threads (e.g., 0.5)")
    parser.add_argument("--user-agent", choices=["default", "chrome", "firefox", "safari", "edge", "mobile", "random"],
                        default="default", help="User agent to use for web requests")
    parser.add_argument("--timeout", type=float, default=15.0, help="Per-request timeout in seconds (default: 15)")
    parser.add_argument("--screenshot-timeout", type=int, default=20,
                        help="Seconds to wait for a page to load before capturing it anyway (default: 20)")
    parser.add_argument("--max-file-size", type=float, default=DEFAULT_MAX_FILE_MB,
                        help=f"Skip documents larger than this many MB (default: {DEFAULT_MAX_FILE_MB})")
    parser.add_argument("--verify-tls", action="store_true",
                        help="Verify TLS certificates on web requests (off by default for assessment targets)")
    parser.add_argument("--no-report", action="store_true",
                        help="Skip the HTML report; write only results.json, metadata.json and run.json")
    parser.add_argument("--no-screenshots", action="store_true",
                        help="Skip landing and form screenshots; forms are still recorded")
    parser.add_argument("--no-map-tiles", action="store_true",
                        help="Do not load OpenStreetMap tiles in the report's GPS map (fully offline report)")
    parser.add_argument("--types", metavar="LIST",
                        help="Only these file types: comma-separated categories and/or extensions "
                             "(e.g. documents,images or pdf,docx,jpg). Default: all. See --list-types")
    parser.add_argument("--exclude-types", metavar="LIST",
                        help="Leave out these categories/extensions (e.g. media,archives or exe,dll)")
    parser.add_argument("--list-types", action="store_true", help="List file-type categories and extensions, then exit")
    web = parser.add_argument_group("web interface (--web)")
    web.add_argument("--host", default="0.0.0.0", help="Bind address (default: 0.0.0.0, all interfaces)")
    web.add_argument("--interface", "-i", metavar="NAME",
                     help="Listen only on this network interface's IPv4 address (e.g. eth0, tun0, tailscale0)")
    web.add_argument("--port", type=int, default=8778, help="Listen port (default: 8778)")
    web.add_argument("--token", default=os.environ.get("SIDIKJARI_TOKEN", ""),
                     help="Access token (default: random per launch, or $SIDIKJARI_TOKEN)")
    web.add_argument("--tls-cert", help="PEM certificate to serve the interface over HTTPS")
    web.add_argument("--tls-key", help="PEM private key for --tls-cert")
    web.add_argument("--max-jobs", type=int, default=2, help="Concurrent scans allowed from the web interface (default: 2)")
    parser.add_argument("--verbose", "-v", action="store_true", help="Debug logging")
    parser.add_argument("--version", action="version", version=f"Sidikjari {get_version()}")
    return parser


def scan_options_from_args(args):
    """Keyword arguments shared by Sidikjari/LocalSidikjari, from parsed CLI args."""
    return dict(threads=args.threads, time_delay=args.time_delay, user_agent=args.user_agent,
                verify_tls=args.verify_tls, max_file_mb=args.max_file_size, timeout=args.timeout,
                screenshot_timeout=args.screenshot_timeout, map_tiles=not args.no_map_tiles,
                make_report=not args.no_report, screenshots=not args.no_screenshots,
                file_types=resolve_file_types([args.types] if args.types else None,
                                              [args.exclude_types] if args.exclude_types else None))


def main():
    parser = build_parser()
    args = parser.parse_args()

    if args.list_types:
        for category in file_type_categories():
            print(f"{category['key']:<13} {category['label']} ({len(category['extensions'])})")
            print("              " + " ".join(category['extensions']))
        return
    try:
        resolve_file_types([args.types] if args.types else None,
                           [args.exclude_types] if args.exclude_types else None)
    except ValueError as e:
        parser.error(f"--types/--exclude-types: {e}")

    if args.threads < 1 or args.depth < 0 or args.time_delay < 0 or args.timeout <= 0 or args.max_file_size <= 0:
        parser.error("--threads must be >= 1; --depth and --time-delay >= 0; --timeout and --max-file-size > 0")
    if args.screenshot_timeout < 5:
        parser.error("--screenshot-timeout must be at least 5 seconds")

    setup_console_logging(args.verbose)

    if args.web:
        if bool(args.tls_cert) != bool(args.tls_key):
            parser.error("--tls-cert and --tls-key must be given together")
        if args.interface and args.host != "0.0.0.0":
            parser.error("use either --host or --interface, not both")
        if not shutil.which('exiftool'):
            print(f"{Fore.RED}Error: ExifTool is required but not found in PATH.{Style.RESET_ALL}")
            sys.exit(1)
        sys.path.insert(0, _SCRIPT_DIR)
        import webui
        webui.serve(args, sys.modules[__name__])
        return

    if not args.url and not args.local:
        parser.print_help()
        print(f"\n{Fore.RED}Error: provide --url or --local (or --web for the web interface){Style.RESET_ALL}")
        sys.exit(1)
    if not args.client:
        parser.error("--client/-c is required for scans")
    try:
        client_slug(args.client)
    except ValueError as e:
        parser.error(f"--client: {e}")
    if args.local and not os.path.isdir(args.local):
        parser.error(f"--local directory does not exist: {args.local}")

    print(f"""{Fore.CYAN}
    ███████████████████████████████████████████████
    █                                             █
    █                 SIDIKJARI                   █
    █                                             █
    █   Metadata extraction and analysis tool     █
    █                                             █
    ███████████████████████████████████████████████
    {Style.RESET_ALL}""")

    if not shutil.which('exiftool'):
        print(f"\n{Fore.RED}Error: ExifTool is required but not found in PATH. Please install ExifTool.{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}Installation instructions: https://exiftool.org/install.html{Style.RESET_ALL}")
        sys.exit(1)

    if args.url and not Sidikjari.find_chrome():
        print(f"\n{Fore.YELLOW}Warning: Chrome/Chromium not found. Website and form screenshots will be skipped.{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}Install google-chrome or chromium, or set SIDIKJARI_CHROME to the browser binary.{Style.RESET_ALL}")

    _, _, run_dir = create_run_dir(args.output, args.client,
                                   target_label_for(url=args.url, local_dir=args.local))
    options = scan_options_from_args(args)
    try:
        if args.url:
            scanner = Sidikjari(target_url=args.url, output_dir=run_dir, depth=args.depth,
                                client=args.client, **options)
        else:
            print(f"{Fore.GREEN}Analyzing local directory: {args.local}{Style.RESET_ALL}")
            scanner = LocalSidikjari(input_dir=args.local, output_dir=run_dir, client=args.client, **options)
    except Exception as e:
        logger.exception("Could not start the scan")
        print(f"\n{Fore.RED}An error occurred: {e}{Style.RESET_ALL}")
        sys.exit(1)

    try:
        report = scanner.run()
    except KeyboardInterrupt:
        scanner.cancel()
        print(f"\n{Fore.YELLOW}Interrupted.{Style.RESET_ALL}")
        sys.exit(130)
    status = scanner.run_meta.get("status")
    sys.exit(0 if status == "completed" else (130 if status == "cancelled" else 2))


if __name__ == "__main__":
    main()
