"""
Tests for the node agent. Standard library only, like the agent:

    python -m unittest discover -s gateway/agent -v
"""
import base64
import hashlib
import http.client
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cloudbalancer_agent as agent  # noqa: E402

SECRET = "s" * 48


def make_files(entries: dict[str, bytes]) -> list[dict]:
    return [{"path": p, "content_b64": base64.b64encode(c).decode(), "mode": 0o644}
            for p, c in entries.items()]


class FakeNginx:
    """Stands in for the reload watcher: records calls, answers as told."""

    def __init__(self):
        self.calls = []
        self.answers = {"test": (True, "syntax is ok", True),
                        "reload": (True, "reloaded", True)}
        self.seen_on_test = {}

    def __call__(self, settings, command):
        self.calls.append(command)
        if command == "test":
            conf = Path(settings.allowed_roots[0]) / "20-servers.conf"
            self.seen_on_test = {"conf": conf.read_text() if conf.exists() else None}
        return self.answers[command]


class StagerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.conf = self.tmp / "conf.d"
        self.ssl = self.tmp / "ssl"
        self.conf.mkdir()
        self.ssl.mkdir()
        (self.conf / "20-servers.conf").write_text("old servers\n")
        self.settings = agent.Settings({
            "AGENT_SECRET": SECRET,
            "AGENT_BIND": "127.0.0.1:0",
            "AGENT_STATE_DIR": str(self.tmp / "state"),
            "AGENT_ALLOWED_ROOTS": f"{self.conf}:{self.ssl}",
            "AGENT_STAGE_TTL": "300",
        })
        self.nginx = FakeNginx()
        self.stager = agent.Stager(self.settings, nginx=self.nginx)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def bundle(self, entries, bundle_id="b1"):
        files = make_files(entries)
        return {"bundle_id": bundle_id, "files": files, "digest": agent.bundle_digest(files)}

    def test_stage_writes_tests_and_commit_reloads(self):
        bundle = self.bundle({
            str(self.conf / "20-servers.conf"): b"new servers\n",
            str(self.ssl / "site" / "cert.pem"): b"CERT",
        })
        result = self.stager.stage(bundle)
        self.assertTrue(result["ok"])
        self.assertEqual(self.nginx.seen_on_test["conf"], "new servers\n")
        self.assertEqual((self.ssl / "site" / "cert.pem").read_bytes(), b"CERT")
        self.assertEqual(self.stager.status()["active_digest"], "")

        self.assertTrue(self.stager.commit({"bundle_id": "b1"})["ok"])
        self.assertEqual(self.nginx.calls, ["test", "reload"])
        self.assertEqual(self.stager.status()["active_digest"], bundle["digest"])

    def test_failed_test_restores_previous_files(self):
        self.nginx.answers["test"] = (False, "emerg: unknown directive", True)
        result = self.stager.stage(self.bundle({
            str(self.conf / "20-servers.conf"): b"broken\n",
            str(self.ssl / "new.pem"): b"NEW",
        }))
        self.assertFalse(result["ok"])
        self.assertIn("unknown directive", result["output"])
        self.assertEqual((self.conf / "20-servers.conf").read_text(), "old servers\n")
        self.assertFalse((self.ssl / "new.pem").exists(), "a file that did not exist is removed")
        self.assertIsNone(self.stager.status()["pending"])

    def test_rollback_after_commit_restores_and_reloads(self):
        self.stager.stage(self.bundle({str(self.conf / "20-servers.conf"): b"v2\n"}))
        self.stager.commit({"bundle_id": "b1"})
        result = self.stager.rollback({"bundle_id": "b1"})
        self.assertTrue(result["ok"])
        self.assertEqual((self.conf / "20-servers.conf").read_text(), "old servers\n")
        self.assertEqual(self.nginx.calls, ["test", "reload", "reload"])
        self.assertEqual(self.stager.status()["active_digest"], "")

    def test_rollback_before_commit_does_not_reload(self):
        self.stager.stage(self.bundle({str(self.conf / "20-servers.conf"): b"v2\n"}))
        self.stager.rollback({"bundle_id": "b1"})
        self.assertEqual(self.nginx.calls, ["test"])
        self.assertEqual((self.conf / "20-servers.conf").read_text(), "old servers\n")

    def test_refused_reload_on_commit_restores(self):
        self.stager.stage(self.bundle({str(self.conf / "20-servers.conf"): b"v2\n"}))
        self.nginx.answers["reload"] = (False, "reload refused", True)
        self.assertFalse(self.stager.commit({"bundle_id": "b1"})["ok"])
        self.assertEqual((self.conf / "20-servers.conf").read_text(), "old servers\n")

    def test_commit_of_unknown_bundle_is_a_conflict(self):
        with self.assertRaises(agent.AgentError) as caught:
            self.stager.commit({"bundle_id": "nope"})
        self.assertEqual(caught.exception.status, 409)

    def test_uncommitted_stage_expires(self):
        self.stager.stage(self.bundle({str(self.conf / "20-servers.conf"): b"v2\n"}))
        self.stager.state["pending"]["staged_at"] -= 301
        self.stager.expire()
        self.assertEqual((self.conf / "20-servers.conf").read_text(), "old servers\n")
        self.assertIsNone(self.stager.status()["pending"])

    def test_new_stage_undoes_an_unfinished_one(self):
        self.stager.stage(self.bundle({str(self.ssl / "a.pem"): b"A"}, "b1"))
        self.stager.stage(self.bundle({str(self.conf / "20-servers.conf"): b"v3\n"}, "b2"))
        self.assertFalse((self.ssl / "a.pem").exists())
        self.assertEqual(self.stager.status()["pending"]["bundle_id"], "b2")

    def test_state_survives_restart(self):
        self.stager.stage(self.bundle({str(self.conf / "20-servers.conf"): b"v2\n"}))
        reborn = agent.Stager(self.settings, nginx=self.nginx)
        self.assertTrue(reborn.commit({"bundle_id": "b1"})["ok"])

    def test_paths_outside_roots_are_refused(self):
        for bad in ["/etc/passwd", f"{self.conf}/../escape.conf", "relative.conf",
                    str(self.tmp / "conf.d-sibling" / "x.conf")]:
            with self.subTest(bad=bad), self.assertRaises(agent.AgentError):
                self.stager.stage(self.bundle({bad: b"x"}))
        self.assertEqual(self.nginx.calls, [], "nothing refused may reach nginx")

    def test_linked_directory_cannot_escape(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        os.symlink(outside, self.ssl / "link")
        with self.assertRaises(agent.AgentError):
            self.stager.stage(self.bundle({str(self.ssl / "link" / "x.pem"): b"x"}))
        self.assertFalse((outside / "x.pem").exists())

    def test_link_at_target_is_replaced_not_followed(self):
        outside = self.tmp / "victim.txt"
        outside.write_text("keep me")
        os.symlink(outside, self.ssl / "cert.pem")
        self.stager.stage(self.bundle({str(self.ssl / "cert.pem"): b"CERT"}))
        self.assertEqual(outside.read_text(), "keep me")
        self.assertEqual((self.ssl / "cert.pem").read_bytes(), b"CERT")

    def test_digest_mismatch_is_refused(self):
        bundle = self.bundle({str(self.ssl / "a.pem"): b"A"})
        bundle["digest"] = "0" * 64
        with self.assertRaises(agent.AgentError):
            self.stager.stage(bundle)


class SettingsTests(unittest.TestCase):
    def test_wildcard_bind_and_short_secret_are_refused(self):
        problems = agent.Settings({"AGENT_SECRET": "short", "AGENT_BIND": "0.0.0.0:8443"}).problems()
        self.assertEqual(len(problems), 2)

    def test_private_bind_is_fine(self):
        self.assertEqual(
            agent.Settings({"AGENT_SECRET": SECRET, "AGENT_BIND": "10.10.0.12:8443"}).problems(), [])


@unittest.skipUnless(shutil.which("openssl"), "needs openssl to make a test certificate")
class HttpTests(unittest.TestCase):
    """The real server, over TLS, as the panel reaches it."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.cert, cls.key = cls.tmp / "agent.crt", cls.tmp / "agent.key"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=agent", "-keyout", str(cls.key), "-out", str(cls.cert)],
            check=True, capture_output=True)
        conf = cls.tmp / "conf.d"
        conf.mkdir()
        cls.settings = agent.Settings({
            "AGENT_SECRET": SECRET, "AGENT_BIND": "127.0.0.1:0",
            "AGENT_STATE_DIR": str(cls.tmp / "state"), "AGENT_ALLOWED_ROOTS": str(conf),
            "AGENT_TLS_CERT": str(cls.cert), "AGENT_TLS_KEY": str(cls.key),
        })
        cls.conf = conf
        stager = agent.Stager(cls.settings, nginx=FakeNginx())
        cls.server = agent.AgentServer(
            ("127.0.0.1", 0), agent.make_handler(cls.settings, stager, agent.NonceCache()))
        agent.tls_wrap(cls.server, str(cls.cert), str(cls.key))
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def request(self, method, path, payload=None, *, secret=SECRET, nonce=None,
                timestamp=None):
        body = json.dumps(payload).encode() if payload is not None else b""
        ts = str(int(time.time()) if timestamp is None else timestamp)
        nonce = nonce or uuid.uuid4().hex
        sig = agent.signature(secret, method=method, path=path, timestamp=ts,
                              nonce=nonce, body=body)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=ctx, timeout=5)
        conn.request(method, path, body=body, headers={
            "X-CB-Timestamp": ts, "X-CB-Nonce": nonce, "X-CB-Signature": sig,
            "Content-Type": "application/json"})
        resp = conn.getresponse()
        data = json.loads(resp.read() or b"{}")
        conn.close()
        return resp.status, data

    def test_signed_status(self):
        status, data = self.request("GET", "/v1/status")
        self.assertEqual(status, 200)
        self.assertEqual(data["agent_version"], agent.VERSION)

    def test_wrong_secret_is_refused(self):
        self.assertEqual(self.request("GET", "/v1/status", secret="x" * 48)[0], 401)

    def test_stale_timestamp_is_refused(self):
        self.assertEqual(
            self.request("GET", "/v1/status", timestamp=int(time.time()) - 600)[0], 401)

    def test_replayed_nonce_is_refused(self):
        nonce = uuid.uuid4().hex
        self.assertEqual(self.request("GET", "/v1/status", nonce=nonce)[0], 200)
        self.assertEqual(self.request("GET", "/v1/status", nonce=nonce)[0], 401)

    def test_stage_and_commit_over_the_wire(self):
        files = make_files({str(self.conf / "x.conf"): b"server {}\n"})
        bundle = {"bundle_id": "wire", "files": files, "digest": agent.bundle_digest(files)}
        self.assertEqual(self.request("POST", "/v1/stage", bundle), (200, {
            "ok": True, "reachable": True, "output": "syntax is ok"}))
        status, data = self.request("POST", "/v1/commit", {"bundle_id": "wire"})
        self.assertEqual((status, data["ok"]), (200, True))

    def test_certificate_fingerprint_is_stable(self):
        der = ssl.PEM_cert_to_DER_cert(self.cert.read_text())
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(__import__("socket").create_connection(("127.0.0.1", self.port))) as s:
            self.assertEqual(hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest(),
                             hashlib.sha256(der).hexdigest())


if __name__ == "__main__":
    unittest.main()
