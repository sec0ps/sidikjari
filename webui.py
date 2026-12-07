# =============================================================================
# Location    webui.py
# Author      Keith Pachulski
# Company     Red Cell Security LLC
# Email       keith@redcellsecurity.org
# Website     www.redcellsecurity.org
#
# Copyright (c) 2026 Keith Pachulski. All rights reserved.
#
# License     MIT License
#
# Purpose     Browser console for Sidikjari: start URL or local-directory
#             scans per client, follow their logs live, cancel them, browse
#             every client's runs, open reports, and download a run as a zip.
#
#             Standard library only (http.server), launched with
#             `python3 sidikjari.py --web`, so it runs in Sidikjari's venv with
#             nothing extra to install. Listens on all interfaces by default
#             and every request except the static assets must carry the access
#             token (?token= on first load, then an HttpOnly cookie, or the
#             X-Sidikjari-Token header). Live updates use Server-Sent Events.
#
# SECURITY NOTICE
#             Reports render content taken from target documents and pages.
#             They are served with a sandboxing Content-Security-Policy (opaque
#             origin, no network access) so nothing in a report can reach this
#             console's API, even if escaping were ever bypassed.
# =============================================================================
"""Token-gated web interface for Sidikjari (started by `sidikjari.py --web`)."""

import hmac
import json
import logging
import os
import queue
import re
import secrets
import shutil
import socket
import ssl
import tempfile
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

logger = logging.getLogger("Sidikjari.web")

WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
_STATIC_TYPES = {".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8",
                 ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png"}
COOKIE_NAME = "sj_token"

CONSOLE_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
               "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
# Reports: opaque sandboxed origin (no cookies, no same-origin API access), no network
# except OpenStreetMap tiles for the GPS map, inline scripts/styles only.
REPORT_CSP = ("sandbox allow-scripts allow-popups allow-popups-to-escape-sandbox; "
              "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
              "img-src data: https://*.tile.openstreetmap.org; font-src data:; connect-src 'none'; "
              "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")

SJ = None          # the sidikjari module (passed in by serve())
RUNNING_VERSION = None   # version.txt at launch; compared with disk to detect an un-restarted update
APP = None         # AppState
_TOKEN = ""


# ===========================================================================
# Application state
# ===========================================================================

class LiveLogHandler(logging.Handler):
    """Forwards a run's log records to SSE subscribers."""

    def __init__(self, app, key):
        super().__init__(level=logging.INFO)
        self.app = app
        self.key = key

    def emit(self, record):
        try:
            self.app.publish("log", {"run": self.key, "line": self.format(record)})
        except Exception:
            pass


class Job:
    def __init__(self, key, client_slug, run_name, scanner):
        self.key = key
        self.client_slug = client_slug
        self.run_name = run_name
        self.scanner = scanner
        self.thread = None


class AppState:
    def __init__(self, base_dir, max_jobs):
        self.base_dir = os.path.abspath(base_dir)
        self.max_jobs = max_jobs
        self.jobs = {}
        self.lock = threading.Lock()
        self.subscribers = []

    # -- SSE fan-out --
    def publish(self, event, data):
        with self.lock:
            subscribers = list(self.subscribers)
        for q in subscribers:
            try:
                q.put_nowait((event, data))
            except queue.Full:
                pass

    def subscribe(self):
        q = queue.Queue(maxsize=2000)
        with self.lock:
            self.subscribers.append(q)
        return q

    def unsubscribe(self, q):
        with self.lock:
            if q in self.subscribers:
                self.subscribers.remove(q)

    # -- jobs --
    def running_jobs(self):
        with self.lock:
            return [j for j in self.jobs.values() if j.thread and j.thread.is_alive()]

    def start_job(self, params):
        if len(self.running_jobs()) >= self.max_jobs:
            raise ValueError(f"{self.max_jobs} scan(s) already running; wait or cancel one (--max-jobs)")
        client = params["client"]
        if params["mode"] == "url":
            label = SJ.target_label_for(url=params["target"])
        else:
            label = SJ.target_label_for(local_dir=params["target"])
        slug, run_name, run_path = SJ.create_run_dir(self.base_dir, client, label)
        options = dict(threads=params["threads"], time_delay=params["time_delay"],
                       user_agent=params["user_agent"], verify_tls=params["verify_tls"],
                       max_file_mb=params["max_file_size"], timeout=params["timeout"],
                       screenshot_timeout=params["screenshot_timeout"], map_tiles=params["map_tiles"],
                       file_types=params["file_types"])
        if params["mode"] == "url":
            scanner = SJ.Sidikjari(target_url=params["target"], output_dir=run_path, depth=params["depth"],
                                   client=client, **options)
        else:
            scanner = SJ.LocalSidikjari(input_dir=params["target"], output_dir=run_path, client=client, **options)

        key = f"{slug}/{run_name}"
        handler = LiveLogHandler(self, key)
        handler.setFormatter(SJ.PlainFormatter(SJ.LOG_FORMAT))
        scanner.log.addHandler(handler)
        job = Job(key, slug, run_name, scanner)

        def worker():
            try:
                scanner.run(print_summary=False)
            except Exception:
                logger.exception("scan %s crashed", key)
            finally:
                self.publish("run", {"run": key, "status": scanner.run_meta.get("status")})

        job.thread = threading.Thread(target=worker, name=f"scan-{run_name}", daemon=True)
        with self.lock:
            self.jobs[key] = job
        # run.json exists before the thread starts, so the run lists immediately
        scanner._write_run_meta(status="queued")
        job.thread.start()
        self.publish("run", {"run": key, "status": "running"})
        return slug, run_name

    def active_job(self, key):
        job = self.job(key)
        return job if job and job.thread and job.thread.is_alive() else None

    def delete_run(self, client, run):
        """Remove a run folder and everything in it. Refuses while the run is active."""
        path = self.run_path(client, run)
        if not path:
            raise LookupError("run not found")
        key = f"{client}/{run}"
        if self.active_job(key):
            raise RuntimeError("run is still active; cancel it first")
        _remove_tree(path, self.base_dir)
        with self.lock:
            self.jobs.pop(key, None)
        client_dir = os.path.join(self.base_dir, client)
        try:
            if not os.listdir(client_dir):
                os.rmdir(client_dir)
        except OSError:
            pass

    def delete_client(self, client):
        """Remove a client folder with all of its runs. Refuses while any of them is active."""
        if not SJ.is_safe_name(client):
            raise LookupError("client not found")
        if os.path.islink(os.path.join(self.base_dir, client)):
            raise LookupError("client not found")
        client_dir = os.path.realpath(os.path.join(self.base_dir, client))
        if not client_dir.startswith(os.path.realpath(self.base_dir) + os.sep) or not os.path.isdir(client_dir):
            raise LookupError("client not found")
        active = [j.key for j in self.running_jobs() if j.client_slug == client]
        if active:
            raise RuntimeError(f"{len(active)} run(s) still active for this client; cancel them first")
        runs = len([d for d in os.listdir(client_dir) if os.path.isdir(os.path.join(client_dir, d))])
        _remove_tree(client_dir, self.base_dir)
        with self.lock:
            for key in [k for k in self.jobs if k.split("/", 1)[0] == client]:
                self.jobs.pop(key, None)
        return runs

    def job(self, key):
        with self.lock:
            return self.jobs.get(key)

    # -- results on disk --
    def run_path(self, client, run):
        if not (SJ.is_safe_name(client) and SJ.is_safe_name(run)):
            return None
        raw = os.path.join(self.base_dir, client, run)
        if os.path.islink(os.path.join(self.base_dir, client)) or os.path.islink(raw):
            return None   # never follow links out of (or across) the results tree
        path = os.path.realpath(raw)
        if not path.startswith(os.path.realpath(self.base_dir) + os.sep) or not os.path.isdir(path):
            return None
        return path

    def run_info(self, client, run):
        path = self.run_path(client, run)
        if not path:
            return None
        meta = SJ.read_run_meta(path) or {"client": client, "client_slug": client, "run": run,
                                         "status": "unknown"}
        meta = dict(meta)
        meta["client_slug"] = client
        meta["run"] = run
        job = self.job(f"{client}/{run}")
        if job and job.thread and job.thread.is_alive():
            meta["status"] = "cancelling" if job.scanner.cancel_event.is_set() else "running"
            meta["counts"] = job.scanner.summary_counts()
        elif meta.get("status") in ("running", "queued"):
            meta["status"] = "interrupted"   # process died mid-run
        report = os.path.join(path, "Sidikjari_report.html")
        meta["has_report"] = os.path.isfile(report)
        return meta

    def list_runs(self):
        clients = []
        try:
            client_names = sorted(os.listdir(self.base_dir), key=str.lower)
        except OSError:
            client_names = []
        for client in client_names:
            client_dir = os.path.join(self.base_dir, client)
            if not SJ.is_safe_name(client) or not os.path.isdir(client_dir):
                continue
            runs = []
            for run in sorted(os.listdir(client_dir), reverse=True):
                info = self.run_info(client, run)
                if info:
                    runs.append(info)
            if runs:
                display = next((r.get("client") for r in runs if r.get("client")), client)
                clients.append({"client_slug": client, "client": display, "runs": runs})
        return clients


# ===========================================================================
# Minimal stdlib HTTP framework (same shape as va-pt automation/webgui.py)
# ===========================================================================

_ROUTES = []


def route(method, pattern):
    rx = re.compile("^" + pattern + "$")

    def deco(fn):
        _ROUTES.append((method, rx, fn))
        return fn
    return deco


class Req:
    def __init__(self, handler, method, path, query, body, cookies):
        self.h = handler
        self.method = method
        self.path = path
        self.query = query
        self._body = body
        self.cookies = cookies

    def json(self):
        if not self._body:
            return {}
        try:
            data = json.loads(self._body.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except (ValueError, UnicodeDecodeError):
            return {}

    def arg(self, key, default=None):
        value = self.query.get(key)
        return value[0] if value else default


def _token_ok(candidate):
    return bool(candidate) and hmac.compare_digest(str(candidate).encode(), _TOKEN.encode())


def _check_token(req):
    # Header, cookie and query are checked independently so a stale cookie from a
    # previous launch never masks a valid ?token in the URL.
    return any(_token_ok(tok) for tok in (req.h.headers.get("X-Sidikjari-Token"),
                                          req.cookies.get(COOKIE_NAME),
                                          req.arg("token")))


def JSON(obj, status=200):
    return ("json", status, obj)


def TEXT(body, status=200, ctype="text/plain; charset=utf-8", headers=None):
    return ("text", status, body, ctype, headers or {})


class Handler(BaseHTTPRequestHandler):
    server_version = "Sidikjari"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    max_body = 64 * 1024

    def log_message(self, fmt, *args):
        logger.debug("%s - " + fmt, self.address_string(), *args)

    def _parse(self, method):
        u = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        if length > self.max_body:
            raise ValueError("request body too large")
        body = self.rfile.read(length) if length else b""
        cookies = {}
        for part in self.headers.get("Cookie", "").split(";"):
            if "=" in part:
                k, _, v = part.strip().partition("=")
                cookies[k] = v
        return Req(self, method, unquote(u.path), parse_qs(u.query), body, cookies)

    def _dispatch(self, method):
        try:
            req = self._parse(method)
        except ValueError as e:
            self._send(400, f"bad request: {e}".encode(), "text/plain; charset=utf-8")
            return
        if req.path != "/" and not req.path.startswith("/static/") and not _check_token(req):
            self._send(401, b"401 - token required", "text/plain; charset=utf-8")
            return
        if method == "POST" and not self.headers.get("Content-Type", "").startswith("application/json"):
            # Cross-site forms cannot send application/json without a CORS preflight
            self._send(415, b"POST requires application/json", "text/plain; charset=utf-8")
            return
        for m, rx, fn in _ROUTES:
            match = rx.match(req.path) if m == method else None
            if match:
                break
        else:
            self._send(404, b"404 not found", "text/plain; charset=utf-8")
            return
        try:
            result = fn(req, **match.groupdict())
        except Exception as e:
            logger.exception("handler error %s %s", method, req.path)
            self._send_json(500, {"error": str(e)})
            return
        if result is None:
            return
        if result[0] == "json":
            self._send_json(result[1], result[2])
        else:
            body = result[2].encode("utf-8") if isinstance(result[2], str) else result[2]
            self._send(result[1], body, result[3], result[4])

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def _common_headers(self, csp=CONSOLE_CSP):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", csp)

    def _send(self, status, body, ctype, headers=None):
        headers = dict(headers or {})
        csp = headers.pop("Content-Security-Policy", CONSOLE_CSP)
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self._common_headers(csp)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_json(self, status, obj):
        self._send(status, json.dumps(obj, default=str).encode("utf-8"), "application/json")


# ===========================================================================
# Routes - UI and static
# ===========================================================================

@route("GET", r"/")
def r_index(req):
    if not _check_token(req):
        return TEXT("401 - token required. Open the URL printed at startup (it carries ?token=...).", 401)
    headers = {}
    if _token_ok(req.arg("token")):
        secure = "; Secure" if getattr(req.h.server, "tls", False) else ""
        headers["Set-Cookie"] = f"{COOKIE_NAME}={_TOKEN}; HttpOnly; SameSite=Strict; Path=/{secure}"
    try:
        with open(os.path.join(WEB_DIR, "index.html"), "rb") as fh:
            body = fh.read()
    except OSError:
        return TEXT("index.html missing", 500)
    return TEXT(body, 200, "text/html; charset=utf-8", headers)


@route("GET", r"/static/(?P<fn>[A-Za-z0-9_.\-]+)")
def r_static(req, fn):
    path = os.path.join(WEB_DIR, fn)
    if not os.path.isfile(path) or os.path.dirname(os.path.abspath(path)) != WEB_DIR:
        return TEXT("not found", 404)
    with open(path, "rb") as fh:
        body = fh.read()
    return TEXT(body, 200, _STATIC_TYPES.get(os.path.splitext(fn)[1].lower(), "application/octet-stream"))


# ===========================================================================
# Routes - API
# ===========================================================================

@route("GET", r"/api/status")
def r_status(req):
    return JSON({
        "version": RUNNING_VERSION,
        "disk_version": SJ.get_version(),
        "api": 3,
        "exiftool": bool(shutil.which("exiftool")),
        "chrome": bool(SJ.Sidikjari.find_chrome()),
        "output_dir": APP.base_dir,
        "running": len(APP.running_jobs()),
        "max_jobs": APP.max_jobs,
        "user_agents": list(SJ.Sidikjari.USER_AGENTS.keys()) + ["random"],
        "file_types": SJ.file_type_categories(),
    })


@route("GET", r"/api/runs")
def r_runs(req):
    return JSON({"clients": APP.list_runs()})


def _num(data, key, default, lo, hi, cast=float):
    try:
        value = cast(data.get(key, default))
    except (TypeError, ValueError):
        raise ValueError(f"{key} must be a number")
    if not lo <= value <= hi:
        raise ValueError(f"{key} must be between {lo} and {hi}")
    return value


def _file_types(value):
    """None/missing -> all types; otherwise a non-empty list of extensions or category keys."""
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError("file_types must be a list of extensions")
    if not value:
        raise ValueError("select at least one file type")
    return SJ.resolve_file_types([",".join(value)])


@route("POST", r"/api/scan")
def r_scan(req):
    data = req.json()
    try:
        client = str(data.get("client") or "").strip()
        SJ.client_slug(client)
        mode = data.get("mode")
        target = str(data.get("target") or "").strip()
        if mode == "url":
            parsed = urlparse(target if "://" in target else f"https://{target}")
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise ValueError("target must be an http(s) URL or hostname")
        elif mode == "local":
            target = os.path.abspath(os.path.expanduser(target))
            if not os.path.isdir(target):
                raise ValueError(f"directory not found on the server: {target}")
        else:
            raise ValueError("mode must be 'url' or 'local'")
        user_agent = data.get("user_agent", "default")
        if user_agent not in list(SJ.Sidikjari.USER_AGENTS) + ["random"]:
            raise ValueError("unknown user_agent")
        params = {
            "client": client, "mode": mode, "target": target,
            "depth": _num(data, "depth", 2, 0, 10, int),
            "threads": _num(data, "threads", 10, 1, 64, int),
            "time_delay": _num(data, "time_delay", 0.0, 0.0, 60.0),
            "timeout": _num(data, "timeout", 15.0, 1.0, 300.0),
            "screenshot_timeout": _num(data, "screenshot_timeout", 20, 5, 300, int),
            "max_file_size": _num(data, "max_file_size", SJ.DEFAULT_MAX_FILE_MB, 0.1, 4096.0),
            "user_agent": user_agent,
            "verify_tls": bool(data.get("verify_tls", False)),
            "map_tiles": bool(data.get("map_tiles", True)),
            "file_types": _file_types(data.get("file_types")),
        }
        slug, run = APP.start_job(params)
    except ValueError as e:
        return JSON({"error": str(e)}, 400)
    logger.info("web: started %s scan of %s for client %s (%s/%s)", params["mode"], params["target"], client, slug, run)
    return JSON({"client_slug": slug, "run": run})


@route("GET", r"/api/runs/(?P<client>[^/]+)/(?P<run>[^/]+)")
def r_run(req, client, run):
    info = APP.run_info(client, run)
    if not info:
        return JSON({"error": "run not found"}, 404)
    if req.arg("log") == "0":
        return JSON(info)
    log_path = os.path.join(APP.run_path(client, run), "Sidikjari.log")
    tail = ""
    try:
        with open(log_path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 200_000))
            tail = fh.read().decode("utf-8", errors="replace")
            if size > 200_000:
                tail = tail.split("\n", 1)[-1]
    except OSError:
        pass
    info["log"] = tail
    return JSON(info)


def _remove_tree(path, base_dir):
    """rmtree confined to the results directory. Symlinks inside are removed, never followed."""
    real = os.path.realpath(path)
    base = os.path.realpath(base_dir)
    if not real.startswith(base + os.sep) or real == base or os.path.islink(path):
        raise PermissionError(f"refusing to delete {path}")
    errors = []
    shutil.rmtree(real, onerror=lambda func, p, exc: errors.append(f"{p}: {exc[1]}"))
    if errors or os.path.exists(real):
        raise OSError("could not delete everything: " + "; ".join(errors[:3]))


@route("POST", r"/api/runs/(?P<client>[^/]+)/(?P<run>[^/]+)/delete")
def r_delete_run(req, client, run):
    try:
        APP.delete_run(client, run)
    except LookupError as e:
        return JSON({"error": str(e)}, 404)
    except RuntimeError as e:
        return JSON({"error": str(e)}, 409)
    except OSError as e:
        return JSON({"error": str(e)}, 500)
    logger.warning("web: deleted run %s/%s and all of its data", client, run)
    APP.publish("run", {"run": f"{client}/{run}", "status": "deleted"})
    return JSON({"ok": True})


@route("POST", r"/api/clients/(?P<client>[^/]+)/delete")
def r_delete_client(req, client):
    data = req.json()
    if data.get("confirm") != client:
        return JSON({"error": "confirmation does not match the client folder name"}, 400)
    try:
        runs = APP.delete_client(client)
    except LookupError as e:
        return JSON({"error": str(e)}, 404)
    except RuntimeError as e:
        return JSON({"error": str(e)}, 409)
    except OSError as e:
        return JSON({"error": str(e)}, 500)
    logger.warning("web: deleted client %s (%d run(s)) and all of its data", client, runs)
    APP.publish("run", {"run": f"{client}/", "status": "deleted"})
    return JSON({"ok": True, "runs": runs})


@route("POST", r"/api/runs/(?P<client>[^/]+)/(?P<run>[^/]+)/cancel")
def r_cancel(req, client, run):
    job = APP.job(f"{client}/{run}")
    if not job or not job.thread or not job.thread.is_alive():
        return JSON({"error": "run is not active"}, 409)
    job.scanner.cancel()
    APP.publish("run", {"run": job.key, "status": "cancelling"})
    return JSON({"ok": True})


@route("GET", r"/runs/(?P<client>[^/]+)/(?P<run>[^/]+)/report")
def r_report(req, client, run):
    path = APP.run_path(client, run)
    report = os.path.join(path, "Sidikjari_report.html") if path else None
    if not report or not os.path.isfile(report):
        return TEXT("report not available (yet)", 404)
    with open(report, "rb") as fh:
        body = fh.read()
    return TEXT(body, 200, "text/html; charset=utf-8", {"Content-Security-Policy": REPORT_CSP})


_METADATA_CACHE = {}
_METADATA_LOCK = threading.Lock()


def _run_json(path, name):
    """Load a JSON file from a run folder, cached by mtime."""
    full = os.path.join(path, name)
    try:
        mtime = os.path.getmtime(full)
    except OSError:
        return None
    with _METADATA_LOCK:
        cached = _METADATA_CACHE.get(full)
        if cached and cached[0] == mtime:
            return cached[1]
    with open(full, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    with _METADATA_LOCK:
        if len(_METADATA_CACHE) > 32:
            _METADATA_CACHE.clear()
        _METADATA_CACHE[full] = (mtime, data)
    return data


@route("GET", r"/api/runs/(?P<client>[^/]+)/(?P<run>[^/]+)/results")
def r_results(req, client, run):
    path = APP.run_path(client, run)
    if not path:
        return JSON({"error": "run not found"}, 404)
    full = os.path.join(path, "results.json")
    if not os.path.isfile(full):
        active = APP.active_job(f"{client}/{run}")
        return JSON({"error": "results are written when the run finishes" if active else
                     "this run has no structured results (it predates Sidikjari 1.4); open its report instead",
                     "pending": bool(active)}, 404)
    with open(full, "rb") as fh:
        body = fh.read()
    return TEXT(body, 200, "application/json")


@route("GET", r"/api/runs/(?P<client>[^/]+)/(?P<run>[^/]+)/documents/(?P<doc>d\d+)")
def r_document_metadata(req, client, run, doc):
    path = APP.run_path(client, run)
    if not path:
        return JSON({"error": "run not found"}, 404)
    try:
        data = _run_json(path, "metadata.json")
    except (OSError, ValueError) as e:
        return JSON({"error": f"metadata unreadable: {e}"}, 500)
    if data is None or doc not in data:
        return JSON({"error": "document not found"}, 404)
    return JSON({"id": doc, "metadata": data[doc]})


_FILE_ROOTS = ("documents", "screenshots", "form_screenshots")
_INLINE_IMAGES = {".png": "image/png"}


@route("GET", r"/api/runs/(?P<client>[^/]+)/(?P<run>[^/]+)/files/(?P<rel>.+)")
def r_run_file(req, client, run, rel):
    """Downloaded documents (always as attachments) and screenshots (inline PNG)."""
    path = APP.run_path(client, run)
    if not path:
        return TEXT("run not found", 404)
    parts = rel.split("/")
    if not parts or parts[0] not in _FILE_ROOTS or any(p in ("", ".", "..") for p in parts):
        return TEXT("not found", 404)
    full = os.path.join(path, *parts)
    real = os.path.realpath(full)
    if not real.startswith(os.path.realpath(path) + os.sep) or not os.path.isfile(real):
        return TEXT("not found", 404)
    probe = full
    while probe != path:
        if os.path.islink(probe):
            return TEXT("not found", 404)
        probe = os.path.dirname(probe)
    ext = os.path.splitext(real)[1].lower()
    inline = parts[0] in ("screenshots", "form_screenshots") and ext in _INLINE_IMAGES
    h = req.h
    size = os.path.getsize(real)
    name = os.path.basename(real).replace('"', "")
    h.send_response(200)
    h.send_header("Content-Type", _INLINE_IMAGES[ext] if inline else "application/octet-stream")
    h.send_header("Content-Length", str(size))
    if not inline:
        from urllib.parse import quote as _quote
        h.send_header("Content-Disposition", f"attachment; filename=\"{name}\"; filename*=UTF-8''{_quote(name)}")
    h._common_headers(REPORT_CSP if inline else CONSOLE_CSP)
    h.end_headers()
    try:
        with open(real, "rb") as fh:
            shutil.copyfileobj(fh, h.wfile, 1 << 20)
    except (BrokenPipeError, ConnectionResetError):
        pass
    return None


@route("GET", r"/api/runs/(?P<client>[^/]+)/(?P<run>[^/]+)/download")
def r_download(req, client, run):
    path = APP.run_path(client, run)
    if not path:
        return TEXT("run not found", 404)
    job = APP.job(f"{client}/{run}")
    if job and job.thread and job.thread.is_alive():
        return TEXT("run still in progress", 409)
    h = req.h
    with tempfile.TemporaryFile() as tmp:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
            for root, _, files in os.walk(path):
                for name in files:
                    full = os.path.join(root, name)
                    if os.path.islink(full):
                        continue
                    zf.write(full, os.path.join(client, run, os.path.relpath(full, path)))
        size = tmp.tell()
        tmp.seek(0)
        h.send_response(200)
        h.send_header("Content-Type", "application/zip")
        h.send_header("Content-Length", str(size))
        h.send_header("Content-Disposition", f'attachment; filename="{client}_{run}.zip"')
        h._common_headers()
        h.end_headers()
        try:
            shutil.copyfileobj(tmp, h.wfile, 1 << 20)
        except (BrokenPipeError, ConnectionResetError):
            pass
    return None


@route("GET", r"/api/stream")
def r_stream(req):
    q = APP.subscribe()
    h = req.h
    try:
        h.send_response(200)
        h.send_header("Content-Type", "text/event-stream")
        h.send_header("Cache-Control", "no-cache")
        h.send_header("X-Accel-Buffering", "no")
        h.send_header("X-Content-Type-Options", "nosniff")
        h.end_headers()
        _sse_write(h, "hello", {"ts": time.time()})
        while True:
            try:
                event, data = q.get(timeout=15)
                _sse_write(h, event, data)
            except queue.Empty:
                _sse_write(h, "ping", {"ts": time.time()})
    except (BrokenPipeError, ConnectionResetError, OSError):
        pass
    finally:
        APP.unsubscribe(q)
        h.close_connection = True
    return None


def _sse_write(h, event, data):
    h.wfile.write(f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n".encode("utf-8"))
    h.wfile.flush()


# ===========================================================================
# Entry point
# ===========================================================================

def interface_ipv4(name):
    """IPv4 address of a network interface, or None. Linux uses the SIOCGIFADDR ioctl;
    other Unix systems fall back to `ip` / `ifconfig` output."""
    import subprocess
    try:
        import fcntl
        import struct
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            packed = fcntl.ioctl(sock.fileno(), 0x8915,  # SIOCGIFADDR
                                 struct.pack('256s', name[:15].encode()))
            return socket.inet_ntoa(packed[20:24])
    except (ImportError, OSError):
        pass
    for cmd in (["ip", "-o", "-4", "addr", "show", "dev", name], ["ifconfig", name]):
        if not shutil.which(cmd[0]):
            continue
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        match = re.search(r'inet (?:addr:)?(\d+\.\d+\.\d+\.\d+)', out)
        if match:
            return match.group(1)
    return None


def list_interfaces():
    """[(name, ipv4 or None)] for every interface the OS reports."""
    try:
        names = [name for _, name in socket.if_nameindex()]
    except (AttributeError, OSError):
        return []
    return [(name, interface_ipv4(name)) for name in names]


def resolve_bind_host(args):
    """--interface wins over --host; returns (address, description)."""
    name = getattr(args, "interface", None)
    if not name:
        return args.host, ("all interfaces" if args.host in ("0.0.0.0", "") else args.host)
    available = list_interfaces()
    if available and name not in {n for n, _ in available}:
        listing = ", ".join(f"{n} ({ip or 'no IPv4'})" for n, ip in available)
        raise SystemExit(f"--interface: no interface named {name!r}. Available: {listing}")
    address = interface_ipv4(name)
    if not address:
        listing = ", ".join(f"{n} ({ip or 'no IPv4'})" for n, ip in available) or "unknown"
        raise SystemExit(f"--interface: {name!r} has no IPv4 address (interfaces: {listing})")
    return address, f"interface {name}"


def _local_addresses():
    addresses = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addresses.add(info[4][0])
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))   # TEST-NET; nothing is sent
            addresses.add(probe.getsockname()[0])
    except OSError:
        pass
    addresses.discard("0.0.0.0")
    return sorted(addresses, key=lambda a: (a.startswith("127."), a))


def serve(args, sidikjari_module):
    global SJ, APP, _TOKEN, RUNNING_VERSION
    SJ = sidikjari_module
    RUNNING_VERSION = SJ.get_version()
    _TOKEN = args.token or secrets.token_urlsafe(24)
    if len(_TOKEN) < 16:
        raise SystemExit("--token must be at least 16 characters")
    os.makedirs(args.output, exist_ok=True)
    APP = AppState(args.output, max_jobs=max(1, getattr(args, "max_jobs", 2)))

    bind_host, bind_desc = resolve_bind_host(args)
    try:
        httpd = ThreadingHTTPServer((bind_host, args.port), Handler)
    except OSError as e:
        raise SystemExit(f"cannot listen on {bind_host}:{args.port}: {e}")
    httpd.daemon_threads = True
    httpd.tls = False
    scheme = "http"
    if args.tls_cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(args.tls_cert, args.tls_key)
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        httpd.tls = True
        scheme = "https"

    hosts = _local_addresses() if bind_host in ("0.0.0.0", "") else [bind_host]
    lines = [f"\n  Sidikjari web interface {SJ.get_version()}", f"  results: {APP.base_dir}",
             f"  listen:  {bind_host}:{args.port} ({bind_desc})"]
    for host in hosts or ["127.0.0.1"]:
        lines.append(f"  open:    {scheme}://{host}:{args.port}/?token={_TOKEN}")
    if not httpd.tls:
        lines.append("  plain HTTP: the token crosses the network in clear text. Use --tls-cert/--tls-key,")
        lines.append("  an SSH tunnel, or a trusted network.")
    print("\n".join(lines) + "\n", flush=True)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down; cancelling active scans", flush=True)
        for job in APP.running_jobs():
            job.scanner.cancel()
        for job in APP.running_jobs():
            job.thread.join(timeout=30)
    finally:
        httpd.server_close()
