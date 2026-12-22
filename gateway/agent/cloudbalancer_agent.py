#!/usr/bin/env python3
"""
CloudBalancer node agent: the control plane's hands on a gateway it does not
share a machine with.

The panel on node A renders the configuration and decides; this process, on
nodes B and C, only applies. It accepts a bundle (Nginx config files plus the
certificates they name), stages it, asks the local Nginx to test it, and
activates or undoes it when told to. Three verbs and a status:

    POST /v1/stage     write the bundle, run `nginx -t`, keep a backup
    POST /v1/commit    reload Nginx onto the staged bundle
    POST /v1/rollback  put the backup back (and reload, if it was committed)
    GET  /v1/status    what this node is serving

A deploy is two-phase across every node -- stage everywhere, then commit
everywhere -- so one node refusing a configuration means no node runs it.

It talks to Nginx the way the panel does on node A: through the reload
watcher's control directory, which runs exactly two fixed commands. The agent
can write files and ask for a test or a reload. It cannot run anything else.

Standard library only. It runs on gateways, and every dependency here is one
more thing to patch on a machine that carries all the traffic.

Security:
  * Listens on the private network only (AGENT_BIND), over TLS. The panel pins
    this certificate by SHA-256 fingerprint, so no CA is involved.
  * Every request is HMAC-SHA256-signed with a per-node secret, over method,
    path, timestamp, nonce and body digest. Stale timestamps and reused nonces
    are refused, so a captured request cannot be replayed.
  * Files are written only under AGENT_ALLOWED_ROOTS, after normalisation.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import shutil
import ssl
import sys
import threading
import time
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERSION = "1"

logger = logging.getLogger("cloudbalancer-agent")

# ---------------------------------------------------------------------------
# Protocol (mirrored in management/apps/nodes/protocol.py; a test keeps the
# two in step)
# ---------------------------------------------------------------------------

MAX_CLOCK_SKEW = 60          # seconds either way
MAX_BODY_BYTES = 64 * 1024 * 1024


def body_digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def signature(secret: str, *, method: str, path: str, timestamp: str,
              nonce: str, body: bytes) -> str:
    message = "\n".join([method.upper(), path, timestamp, nonce, body_digest(body)])
    return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


def bundle_digest(files: list[dict]) -> str:
    """Order-independent digest of a bundle's paths and contents."""
    h = hashlib.sha256()
    for item in sorted(files, key=lambda f: f["path"]):
        h.update(item["path"].encode())
        h.update(b"\0")
        h.update(hashlib.sha256(base64.b64decode(item["content_b64"])).digest())
        h.update(b"\0")
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

class Settings:
    def __init__(self, env: dict[str, str]):
        self.secret = env.get("AGENT_SECRET", "")
        bind = env.get("AGENT_BIND", "")
        host, _, port = bind.rpartition(":")
        self.host = host
        self.port = int(port or 8443)
        self.tls_cert = env.get("AGENT_TLS_CERT", "/etc/cloudbalancer-agent/tls/agent.crt")
        self.tls_key = env.get("AGENT_TLS_KEY", "/etc/cloudbalancer-agent/tls/agent.key")
        self.control_dir = Path(env.get("AGENT_CONTROL_DIR", "/var/run/cloudbalancer"))
        self.control_timeout = int(env.get("AGENT_CONTROL_TIMEOUT", "30"))
        self.state_dir = Path(env.get("AGENT_STATE_DIR", "/var/lib/cloudbalancer-agent"))
        self.allowed_roots = [
            Path(p) for p in env.get(
                "AGENT_ALLOWED_ROOTS",
                "/etc/nginx/conf.d:/etc/nginx/ssl:/etc/letsencrypt:/etc/nginx/client-ca",
            ).split(":") if p
        ]
        # How long a staged-but-never-committed bundle may sit on disk. The
        # panel commits within seconds; if it dies in between, the node goes
        # back to what it was serving rather than loading the half-finished
        # deploy at its next restart.
        self.stage_ttl = int(env.get("AGENT_STAGE_TTL", "300"))

    def problems(self) -> list[str]:
        found = []
        if len(self.secret) < 32:
            found.append("AGENT_SECRET must be set, at least 32 characters")
        if not self.host or self.host in ("0.0.0.0", "::", "*"):
            found.append(
                "AGENT_BIND must name the private address to listen on "
                "(e.g. 10.10.0.12:8443), never a wildcard: the agent must not be "
                "reachable from the public network"
            )
        return found


# ---------------------------------------------------------------------------
# Nginx, through the reload watcher
# ---------------------------------------------------------------------------

def ask_nginx(settings: Settings, command: str) -> tuple[bool, str, bool]:
    """(success, output, reachable) -- the same contract as the panel's."""
    requests = settings.control_dir / "requests"
    results = settings.control_dir / "results"
    if not settings.control_dir.is_dir():
        return False, f"No control directory at {settings.control_dir}", False

    request_id = uuid.uuid4().hex
    try:
        requests.mkdir(parents=True, exist_ok=True)
        results.mkdir(parents=True, exist_ok=True)
        partial = requests / f".{request_id}.partial"
        partial.write_text(command)
        partial.rename(requests / request_id)
    except OSError as exc:
        return False, f"Could not write a control request: {exc}", False

    answer = results / request_id
    deadline = time.monotonic() + settings.control_timeout
    while time.monotonic() < deadline:
        if answer.exists():
            try:
                body = answer.read_text()
            except OSError:
                time.sleep(0.05)
                continue
            finally:
                answer.unlink(missing_ok=True)
            code, _, output = body.partition("\n")
            return code.strip() == "0", output.strip(), True
        time.sleep(0.1)
    return False, (
        f"Nginx did not answer '{command}' within {settings.control_timeout}s; "
        "is the gateway container and its reload watcher running?"
    ), False


# ---------------------------------------------------------------------------
# Staging
# ---------------------------------------------------------------------------

class AgentError(Exception):
    def __init__(self, message: str, status: int = HTTPStatus.BAD_REQUEST):
        super().__init__(message)
        self.status = status


class Stager:
    """
    One bundle in flight at a time, with a backup of everything it replaced.

    State survives a restart of the agent (state.json beside the backup), so
    a crash between stage and commit still rolls back on schedule.
    """

    def __init__(self, settings: Settings, nginx=ask_nginx):
        self.settings = settings
        self.nginx = nginx
        self.lock = threading.RLock()
        self.state_dir = settings.state_dir
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state = self._load_state()

    # -- state -------------------------------------------------------------

    @property
    def _state_file(self) -> Path:
        return self.state_dir / "state.json"

    def _load_state(self) -> dict:
        try:
            return json.loads(self._state_file.read_text())
        except (OSError, ValueError):
            return {"active_digest": "", "active_bundle": "", "pending": None}

    def _save_state(self) -> None:
        tmp = self._state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, indent=2))
        os.replace(tmp, self._state_file)

    # -- paths -------------------------------------------------------------

    def _target(self, raw: str) -> Path:
        if not isinstance(raw, str) or not raw.startswith("/") or "\0" in raw:
            raise AgentError(f"Refused path {raw!r}: must be absolute")
        if ".." in raw.split("/"):
            raise AgentError(f"Refused path {raw!r}: contains '..'")
        path = Path(os.path.normpath(raw))
        # Resolve the directories, not the file: a link *at* the target is
        # replaced by the write, never followed, but a linked parent directory
        # would carry the write somewhere else.
        existing = path.parent
        while not existing.exists() and existing != existing.parent:
            existing = existing.parent
        real = existing.resolve() / path.relative_to(existing)
        for root in self.settings.allowed_roots:
            root_real = root.resolve()
            if root_real in real.parents:
                return path
        raise AgentError(
            f"Refused path {raw!r}: outside the directories this agent manages "
            f"({', '.join(str(r) for r in self.settings.allowed_roots)})"
        )

    # -- verbs -------------------------------------------------------------

    def status(self) -> dict:
        with self.lock:
            self.expire()
            pending = self.state.get("pending")
            return {
                "agent_version": VERSION,
                "active_digest": self.state.get("active_digest", ""),
                "active_bundle": self.state.get("active_bundle", ""),
                "pending": {
                    "bundle_id": pending["bundle_id"],
                    "digest": pending["digest"],
                    "committed": pending["committed"],
                } if pending else None,
            }

    def stage(self, payload: dict) -> dict:
        bundle_id = str(payload.get("bundle_id") or "")
        files = payload.get("files")
        digest = str(payload.get("digest") or "")
        if not bundle_id or not isinstance(files, list) or not files:
            raise AgentError("A bundle needs bundle_id, digest and a non-empty files list")
        try:
            actual = bundle_digest(files)
        except (KeyError, TypeError, ValueError) as exc:
            raise AgentError(f"Malformed bundle: {exc}")
        if not hmac.compare_digest(actual, digest):
            raise AgentError("Bundle digest does not match its contents")

        targets = [(self._target(f["path"]), base64.b64decode(f["content_b64"]),
                    int(f.get("mode", 0o644)) & 0o777) for f in files]

        with self.lock:
            pending = self.state.get("pending")
            if pending and not pending["committed"]:
                # A deploy that never finished; undo it before starting over.
                self._restore(pending)
            stage_dir = self.state_dir / "stages" / _safe_name(bundle_id)
            shutil.rmtree(stage_dir, ignore_errors=True)
            backup = stage_dir / "backup"
            backup.mkdir(parents=True)

            manifest = []
            for index, (path, _, _) in enumerate(targets):
                entry = {"path": str(path), "existed": path.exists() or path.is_symlink()}
                if path.exists():
                    copy = backup / str(index)
                    shutil.copyfile(path, copy)  # follows links: saves content
                    entry["copy"] = str(copy)
                    entry["mode"] = path.stat().st_mode & 0o777
                manifest.append(entry)

            pending = {
                "bundle_id": bundle_id,
                "digest": digest,
                "committed": False,
                "staged_at": time.time(),
                "manifest": manifest,
                "stage_dir": str(stage_dir),
                "previous_digest": self.state.get("active_digest", ""),
                "previous_bundle": self.state.get("active_bundle", ""),
            }
            self.state["pending"] = pending
            self._save_state()

            try:
                for path, content, mode in targets:
                    _atomic_write(path, content, mode)
            except OSError as exc:
                self._restore(pending)
                raise AgentError(f"Could not write the bundle: {exc}",
                                 HTTPStatus.INTERNAL_SERVER_ERROR)

            ok, output, reachable = self.nginx(self.settings, "test")
            if not ok:
                self._restore(pending)
                return {"ok": False, "reachable": reachable, "output": output}
            logger.info("Staged bundle %s (%d files), nginx -t ok", bundle_id, len(targets))
            return {"ok": True, "reachable": True, "output": output}

    def commit(self, payload: dict) -> dict:
        with self.lock:
            pending = self._pending_for(payload)
            if pending["committed"]:
                return {"ok": True, "reachable": True, "output": "already committed"}
            ok, output, reachable = self.nginx(self.settings, "reload")
            if not ok:
                if reachable:
                    self._restore(pending)
                    self.nginx(self.settings, "reload")
                return {"ok": False, "reachable": reachable, "output": output}
            pending["committed"] = True
            self.state["active_digest"] = pending["digest"]
            self.state["active_bundle"] = pending["bundle_id"]
            self._save_state()
            logger.info("Committed bundle %s", pending["bundle_id"])
            return {"ok": True, "reachable": True, "output": output}

    def rollback(self, payload: dict) -> dict:
        with self.lock:
            pending = self._pending_for(payload)
            was_committed = pending["committed"]
            self._restore(pending)
            if was_committed:
                ok, output, reachable = self.nginx(self.settings, "reload")
                return {"ok": ok, "reachable": reachable, "output": output}
            return {"ok": True, "reachable": True, "output": "restored"}

    def expire(self) -> None:
        with self.lock:
            pending = self.state.get("pending")
            if (pending and not pending["committed"]
                    and time.time() - pending["staged_at"] > self.settings.stage_ttl):
                logger.warning("Bundle %s was never committed; rolling back",
                               pending["bundle_id"])
                self._restore(pending)

    # -- internals ---------------------------------------------------------

    def _pending_for(self, payload: dict) -> dict:
        pending = self.state.get("pending")
        bundle_id = str(payload.get("bundle_id") or "")
        if not pending or pending["bundle_id"] != bundle_id:
            raise AgentError(f"Bundle {bundle_id!r} is not staged here",
                             HTTPStatus.CONFLICT)
        return pending

    def _restore(self, pending: dict) -> None:
        for entry in pending["manifest"]:
            path = Path(entry["path"])
            if entry.get("copy"):
                _atomic_write(path, Path(entry["copy"]).read_bytes(), entry.get("mode", 0o644))
            elif not entry["existed"]:
                path.unlink(missing_ok=True)
        if pending["committed"]:
            self.state["active_digest"] = pending.get("previous_digest", "")
            self.state["active_bundle"] = pending.get("previous_bundle", "")
        self.state["pending"] = None
        self._save_state()
        shutil.rmtree(pending["stage_dir"], ignore_errors=True)
        logger.info("Restored the files bundle %s replaced", pending["bundle_id"])


def _safe_name(value: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in value)[:100]


def _atomic_write(path: Path, content: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    with open(tmp, "wb") as fh:
        fh.write(content)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)  # replaces a symlink itself, never its target


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

class NonceCache:
    def __init__(self, ttl: int = MAX_CLOCK_SKEW * 2):
        self.ttl = ttl
        self.seen: dict[str, float] = {}
        self.lock = threading.Lock()

    def claim(self, nonce: str) -> bool:
        now = time.time()
        with self.lock:
            for key in [k for k, t in self.seen.items() if now - t > self.ttl]:
                del self.seen[key]
            if nonce in self.seen:
                return False
            self.seen[nonce] = now
            return True


def make_handler(settings: Settings, stager: Stager, nonces: NonceCache):
    class Handler(BaseHTTPRequestHandler):
        server_version = f"cloudbalancer-agent/{VERSION}"
        sys_version = ""

        def log_message(self, fmt, *args):  # route through logging
            logger.info("%s %s", self.address_string(), fmt % args)

        def _reply(self, status: int, payload: dict) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authenticated_body(self) -> bytes | None:
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY_BYTES:
                self._reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "bundle too large"})
                return None
            body = self.rfile.read(length) if length else b""
            timestamp = self.headers.get("X-CB-Timestamp", "")
            nonce = self.headers.get("X-CB-Nonce", "")
            sent = self.headers.get("X-CB-Signature", "")
            try:
                skew = abs(time.time() - int(timestamp))
            except ValueError:
                skew = None
            expected = signature(settings.secret, method=self.command, path=self.path,
                                 timestamp=timestamp, nonce=nonce, body=body)
            if (skew is None or skew > MAX_CLOCK_SKEW or len(nonce) < 16
                    or not hmac.compare_digest(expected, sent)):
                # One answer for every failure: which check failed is a hint.
                self._reply(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                return None
            if not nonces.claim(nonce):
                self._reply(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                return None
            return body

        def do_GET(self):
            body = self._authenticated_body()
            if body is None:
                return
            if self.path == "/v1/status":
                return self._reply(HTTPStatus.OK, stager.status())
            self._reply(HTTPStatus.NOT_FOUND, {"error": "not found"})

        def do_POST(self):
            body = self._authenticated_body()
            if body is None:
                return
            verbs = {"/v1/stage": stager.stage, "/v1/commit": stager.commit,
                     "/v1/rollback": stager.rollback}
            verb = verbs.get(self.path)
            if verb is None:
                return self._reply(HTTPStatus.NOT_FOUND, {"error": "not found"})
            try:
                payload = json.loads(body or b"{}")
                if not isinstance(payload, dict):
                    raise ValueError("body must be a JSON object")
            except ValueError as exc:
                return self._reply(HTTPStatus.BAD_REQUEST, {"error": f"bad JSON: {exc}"})
            try:
                return self._reply(HTTPStatus.OK, verb(payload))
            except AgentError as exc:
                return self._reply(exc.status, {"ok": False, "error": str(exc)})
            except Exception as exc:  # report, never die mid-deploy
                logger.exception("%s failed", self.path)
                return self._reply(HTTPStatus.INTERNAL_SERVER_ERROR,
                                   {"ok": False, "error": f"agent error: {exc}"})

    return Handler


class AgentServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # A peer that hangs up or fails the handshake is not an agent fault.
        if isinstance(sys.exc_info()[1], (ConnectionError, ssl.SSLError, TimeoutError)):
            logger.debug("Connection from %s dropped", client_address)
            return
        super().handle_error(request, client_address)


def tls_wrap(server: ThreadingHTTPServer, cert: str, key: str) -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    # The handshake runs on first read, in the connection's own thread: done
    # in accept() it would let one slow client stall every other.
    server.socket = context.wrap_socket(
        server.socket, server_side=True, do_handshake_on_connect=False)


def serve(settings: Settings) -> None:
    stager = Stager(settings)
    server = AgentServer((settings.host, settings.port),
                         make_handler(settings, stager, NonceCache()))
    tls_wrap(server, settings.tls_cert, settings.tls_key)

    def reaper():
        while True:
            time.sleep(5)
            try:
                stager.expire()
            except Exception:
                logger.exception("Could not expire a stale stage")

    threading.Thread(target=reaper, daemon=True).start()
    logger.info("Listening on %s:%s", settings.host, settings.port)
    server.serve_forever()


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    settings = Settings(dict(os.environ))
    problems = settings.problems()
    if problems:
        for problem in problems:
            logger.error(problem)
        return 2
    serve(settings)
    return 0


if __name__ == "__main__":
    sys.exit(main())
