"""
Multi-node deploys.

The rule under test throughout: a node that *refuses* a configuration stops it
everywhere; a node that *cannot be reached* is skipped and caught up later.
"""
import base64
import importlib.util
import shutil
import ssl
import subprocess
import tempfile
import threading
from pathlib import Path
from unittest import mock

from django.conf import settings
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from apps.backends.services import backend_create, instance_add
from apps.domains.services import domain_create
from apps.gateway.services import config_deploy, config_write
from apps.nodes import protocol
from apps.nodes.bundle import BundleError, build_bundle, referenced_paths
from apps.nodes.client import AgentAnswer
from apps.nodes.models import GatewayNode, NodeDeployResult
from apps.nodes.services import node_create
from apps.nodes.tasks import poll_nodes
from apps.routing.models import ConfigDeployLog
from apps.routing.services import rule_create
from common.types import NginxTestResult

AGENT_PATH = Path(settings.BASE_DIR).parent / "gateway" / "agent" / "cloudbalancer_agent.py"
FINGERPRINT = "ab" * 32

OK = NginxTestResult(success=True, output="ok", reachable=True)


def load_agent():
    spec = importlib.util.spec_from_file_location("cloudbalancer_agent", AGENT_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def answer(ok=True, reachable=True, output="", **data):
    return AgentAnswer(ok, reachable, output, {"ok": ok, **data})


@mock.patch("apps.gateway.services.nginx_reload", return_value=OK)
@mock.patch("apps.gateway.services.nginx_test", return_value=OK)
class DeployAcrossNodesTests(TestCase):
    def setUp(self):
        backend = backend_create(name="api")
        instance_add(backend=backend, address="10.0.0.1", port=8080)
        domain = domain_create(name="api.example.com")
        rule_create(domain_id=domain.pk, backend_id=backend.pk)
        self.b, _ = node_create(name="gateway-b", address="10.10.0.12", port=8443,
                                tls_fingerprint=FINGERPRINT)
        self.c, _ = node_create(name="gateway-c", address="10.10.0.13", port=8443,
                                tls_fingerprint=FINGERPRINT)

    def live(self) -> str:
        return (Path(settings.NGINX_CONF_DIR) / "20-servers.conf").read_text()

    def results(self, log) -> dict[str, str]:
        return dict(NodeDeployResult.objects.filter(deploy=log)
                    .values_list("node_name", "status"))

    def test_without_nodes_nothing_changes(self, *_):
        GatewayNode.objects.all().delete()
        with mock.patch("apps.nodes.client.call") as call:
            log = config_deploy()
        self.assertEqual(log.status, ConfigDeployLog.Status.DEPLOYED)
        self.assertEqual(log.bundle_digest, "")
        call.assert_not_called()

    def test_all_nodes_stage_then_commit(self, test, reload):
        with mock.patch("apps.nodes.client.stage", return_value=answer()) as stage, \
             mock.patch("apps.nodes.client.commit", return_value=answer()) as commit:
            log = config_deploy()
        self.assertEqual(log.status, ConfigDeployLog.Status.DEPLOYED)
        self.assertEqual(log.error_output, "")
        self.assertEqual(stage.call_count, 2)
        self.assertEqual(commit.call_count, 2)
        self.assertEqual(self.results(log), {"gateway-b": "committed", "gateway-c": "committed"})
        self.b.refresh_from_db()
        self.assertEqual(self.b.active_digest, log.bundle_digest)
        # Every node gets the identical bundle.
        sent = [c.args[1] for c in stage.call_args_list]
        self.assertEqual(sent[0]["digest"], sent[1]["digest"])

    def test_one_refusal_stops_the_deploy_everywhere(self, test, reload):
        config_write({"20-servers.conf": "# before\n"})

        def stage(node, bundle):
            if node.name == "gateway-c":
                return answer(ok=False, output="[emerg] cannot load certificate")
            return answer()

        with mock.patch("apps.nodes.client.stage", side_effect=stage), \
             mock.patch("apps.nodes.client.rollback", return_value=answer()) as rollback, \
             mock.patch("apps.nodes.client.commit") as commit:
            log = config_deploy()

        self.assertEqual(log.status, ConfigDeployLog.Status.FAILED)
        self.assertIn("gateway-c", log.error_output)
        self.assertIn("cannot load certificate", log.error_output)
        self.assertEqual(self.live(), "# before\n", "node A is restored too")
        reload.assert_not_called()
        commit.assert_not_called()
        self.assertEqual([c.args[0].name for c in rollback.call_args_list], ["gateway-b"])
        self.assertEqual(self.results(log), {"gateway-b": "rolled_back", "gateway-c": "refused"})

    def test_unreachable_node_is_skipped_not_fatal(self, test, reload):
        def stage(node, bundle):
            if node.name == "gateway-c":
                return answer(ok=False, reachable=False, output="timed out")
            return answer()

        with mock.patch("apps.nodes.client.stage", side_effect=stage), \
             mock.patch("apps.nodes.client.commit", return_value=answer()) as commit:
            log = config_deploy()

        self.assertEqual(log.status, ConfigDeployLog.Status.DEPLOYED)
        self.assertIn("gateway-c: timed out", log.error_output)
        self.assertEqual([c.args[0].name for c in commit.call_args_list], ["gateway-b"])
        self.assertEqual(self.results(log), {"gateway-b": "committed", "gateway-c": "unreachable"})
        reload.assert_called_once()

    def test_refused_reload_on_a_node_rolls_everyone_back(self, test, reload):
        config_write({"20-servers.conf": "# before\n"})

        def commit(node, bundle_id):
            if node.name == "gateway-b":
                return answer(ok=False, output="reload refused")
            return answer()

        with mock.patch("apps.nodes.client.stage", return_value=answer()), \
             mock.patch("apps.nodes.client.commit", side_effect=commit), \
             mock.patch("apps.nodes.client.rollback", return_value=answer()) as rollback:
            log = config_deploy()

        self.assertEqual(log.status, ConfigDeployLog.Status.FAILED)
        self.assertEqual(self.live(), "# before\n")
        self.assertEqual(reload.call_count, 2, "A reloads onto the new, then back")
        self.assertEqual([c.args[0].name for c in rollback.call_args_list], ["gateway-c"])
        self.assertEqual(self.results(log),
                         {"gateway-b": "commit_failed", "gateway-c": "rolled_back"})

    def test_local_reload_refusal_rolls_back_staged_nodes(self, test, reload):
        reload.return_value = NginxTestResult(success=False, output="no", reachable=True)
        with mock.patch("apps.nodes.client.stage", return_value=answer()), \
             mock.patch("apps.nodes.client.rollback", return_value=answer()) as rollback, \
             mock.patch("apps.nodes.client.commit") as commit:
            log = config_deploy()
        self.assertEqual(log.status, ConfigDeployLog.Status.FAILED)
        self.assertEqual(rollback.call_count, 2)
        commit.assert_not_called()

    def test_local_refusal_never_contacts_nodes(self, test, reload):
        test.return_value = NginxTestResult(success=False, output="bad", reachable=True)
        with mock.patch("apps.nodes.client.call") as call:
            config_deploy()
        call.assert_not_called()

    def test_disabled_node_is_left_out(self, *_):
        self.c.is_enabled = False
        self.c.save()
        with mock.patch("apps.nodes.client.stage", return_value=answer()) as stage, \
             mock.patch("apps.nodes.client.commit", return_value=answer()):
            config_deploy()
        self.assertEqual([c.args[0].name for c in stage.call_args_list], ["gateway-b"])


class BundleTests(TestCase):
    def setUp(self):
        self.store = Path(tempfile.mkdtemp())
        (self.store / "live" / "site").mkdir(parents=True)
        (self.store / "archive").mkdir()
        (self.store / "archive" / "fullchain1.pem").write_text("CHAIN")
        (self.store / "live" / "site" / "fullchain.pem").symlink_to(
            self.store / "archive" / "fullchain1.pem")
        (self.store / "live" / "site" / "privkey.pem").write_text("KEY")

    def tearDown(self):
        shutil.rmtree(self.store, ignore_errors=True)

    def configs(self):
        return {"20-servers.conf": (
            f"    ssl_certificate     {self.store}/live/site/fullchain.pem;\n"
            f"    ssl_certificate_key {self.store}/live/site/privkey.pem;\n"
            "    ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;\n"
            "    ssl_certificate $cert_var;\n")}

    def test_ships_conf_and_certificates_under_managed_roots(self):
        with override_settings(NODE_BUNDLE_ROOTS=[str(self.store)], NODE_CONF_DIR="/etc/nginx/conf.d"):
            bundle = build_bundle(self.configs())
        files = {f["path"]: f for f in bundle.files}
        self.assertIn("/etc/nginx/conf.d/20-servers.conf", files)
        chain = files[f"{self.store}/live/site/fullchain.pem"]
        self.assertEqual(base64.b64decode(chain["content_b64"]), b"CHAIN", "links are followed")
        self.assertEqual(files[f"{self.store}/live/site/privkey.pem"]["mode"], 0o600)
        self.assertNotIn("/etc/ssl/certs/ca-certificates.crt", files, "image files stay")
        self.assertEqual(len(files), 3)

    def test_digest_is_stable_and_content_sensitive(self):
        with override_settings(NODE_BUNDLE_ROOTS=[str(self.store)]):
            one, two = build_bundle(self.configs()), build_bundle(self.configs())
            self.assertEqual(one.digest, two.digest)
            self.assertNotEqual(one.bundle_id, two.bundle_id)
            (self.store / "live" / "site" / "privkey.pem").write_text("RENEWED")
            self.assertNotEqual(build_bundle(self.configs()).digest, one.digest)

    def test_missing_certificate_fails_loudly(self):
        (self.store / "live" / "site" / "privkey.pem").unlink()
        with override_settings(NODE_BUNDLE_ROOTS=[str(self.store)]), self.assertRaises(BundleError):
            build_bundle(self.configs())

    def test_variables_are_not_paths(self):
        self.assertNotIn("$cert_var", referenced_paths(self.configs()))


@mock.patch("apps.nodes.tasks.alert_raise")
@mock.patch("apps.nodes.tasks.alert_resolve")
class PollTests(TestCase):
    def setUp(self):
        self.node, _ = node_create(name="gateway-b", address="10.10.0.12", port=8443,
                                   tls_fingerprint=FINGERPRINT)
        self.log = ConfigDeployLog.objects.create(
            status=ConfigDeployLog.Status.DEPLOYED, config_snapshot="", bundle_digest="d1")

    def test_unreachable_node_raises_critical_alert(self, resolve, raise_):
        with mock.patch("apps.nodes.client.status",
                        return_value=answer(ok=False, reachable=False, output="refused")):
            report = poll_nodes()
        self.assertEqual(report["unreachable"], ["gateway-b"])
        self.assertEqual(raise_.call_args.kwargs["severity"], "critical")

    def test_lagging_node_gets_the_same_bundle_again(self, resolve, raise_):
        bundle = mock.Mock(digest="d1", bundle_id="x")
        with mock.patch("apps.nodes.client.status",
                        return_value=answer(agent_version="1", active_digest="old")), \
             mock.patch("apps.nodes.tasks.build_bundle", return_value=bundle), \
             mock.patch("apps.nodes.services.push_to_node", return_value=True) as push:
            report = poll_nodes()
        self.assertEqual(report["resynced"], ["gateway-b"])
        self.assertEqual(push.call_args.kwargs["deploy"], self.log)

    def test_changed_config_means_a_full_deploy_not_a_push(self, resolve, raise_):
        with mock.patch("apps.nodes.client.status",
                        return_value=answer(agent_version="1", active_digest="old")), \
             mock.patch("apps.nodes.tasks.build_bundle", return_value=mock.Mock(digest="d2")), \
             mock.patch("apps.nodes.services.push_to_node") as push, \
             mock.patch("apps.gateway.tasks.request_config_deploy") as deploy:
            report = poll_nodes()
        self.assertTrue(report["redeploy"])
        push.assert_not_called()
        deploy.assert_called_once()

    def test_a_recent_refusal_is_not_retried_every_poll(self, resolve, raise_):
        ConfigDeployLog.objects.create(status=ConfigDeployLog.Status.FAILED, config_snapshot="")
        with mock.patch("apps.nodes.client.status",
                        return_value=answer(agent_version="1", active_digest="old")), \
             mock.patch("apps.nodes.tasks.build_bundle", return_value=mock.Mock(digest="d2")), \
             mock.patch("apps.gateway.tasks.request_config_deploy") as deploy:
            report = poll_nodes()
        self.assertFalse(report["redeploy"])
        deploy.assert_not_called()

    def test_first_node_with_no_multi_node_deploy_yet_gets_one(self, resolve, raise_):
        self.log.delete()
        with mock.patch("apps.nodes.client.status",
                        return_value=answer(agent_version="1", active_digest="")), \
             mock.patch("apps.gateway.tasks.request_config_deploy") as deploy:
            report = poll_nodes()
        self.assertTrue(report["redeploy"])
        deploy.assert_called_once()

    def test_in_sync_node_is_left_alone(self, resolve, raise_):
        with mock.patch("apps.nodes.client.status",
                        return_value=answer(agent_version="1", active_digest="d1")), \
             mock.patch("apps.nodes.tasks.build_bundle") as build:
            poll_nodes()
        build.assert_not_called()


class NodeApiTests(TestCase):
    def setUp(self):
        from apps.security.testing import make_operator, sign_in
        self.api = APIClient()
        sign_in(self.api, user=make_operator(username="admin"))

    def test_register_answers_secret_once(self):
        response = self.api.post("/api/v1/nodes/", {
            "name": "gateway-b", "address": "10.10.0.12",
            "tls_fingerprint": ":".join(["AB"] * 32)}, format="json")
        self.assertEqual(response.status_code, 201, response.content)
        self.assertGreaterEqual(len(response.data["secret"]), 32)
        self.assertEqual(response.data["tls_fingerprint"], "ab" * 32)
        listing = self.api.get("/api/v1/nodes/")
        self.assertNotIn("secret", listing.data["nodes"][0])

    def test_public_address_is_refused(self):
        response = self.api.post("/api/v1/nodes/", {
            "name": "gateway-b", "address": "103.159.2.145", "tls_fingerprint": "ab" * 32},
            format="json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("address", response.data)


class PeerListenerTests(TestCase):
    """
    With NODE_PRIMARY_ADDRESS set, every node forwards ACME misses to A and A
    publishes a peer listener that admits registered nodes only.
    """

    def setUp(self):
        backend = backend_create(name="web")
        instance_add(backend=backend, address="10.20.0.5", port=80)
        self.plain = domain_create(name="plain.example.com")
        rule_create(domain_id=self.plain.id, backend_id=backend.id, match_value="/")
        self.passthrough = domain_create(name="own-certs.example.com")
        rule_create(domain_id=self.passthrough.id, backend_id=backend.id, match_value="/")
        self.passthrough.acme_challenge_passthrough = True
        self.passthrough.save()

    def _server(self, config: str, name: str) -> str:
        start = config.index(f"server_name {name};")
        end = config.find("server_name ", start + 1)
        return config[start:end if end != -1 else None]

    def test_every_rendered_file_is_backed_up_and_restored(self):
        """A file missing from MANAGED_FILES survives a rollback it should not."""
        from apps.gateway.services import MANAGED_FILES, config_render
        self.assertEqual(set(config_render()), set(MANAGED_FILES))

    def test_single_node_config_is_unchanged(self):
        from apps.gateway.services import config_render
        config = config_render()
        self.assertNotIn("server {", config["03-peers.conf"])
        self.assertNotIn("@acme_peer", config["20-servers.conf"])
        self.assertIn("try_files $uri =404;", self._server(config["20-servers.conf"],
                                                           "plain.example.com"))

    @override_settings(NODE_PRIMARY_ADDRESS="10.10.0.11")
    def test_challenges_fall_back_to_node_a(self):
        from apps.gateway.services import config_render
        node_create(name="gateway-b", address="10.10.0.12", port=8443,
                    tls_fingerprint="ab" * 32)
        config = config_render()

        plain = self._server(config["20-servers.conf"], "plain.example.com")
        self.assertIn("try_files $uri @acme_peer;", plain)
        self.assertIn("proxy_pass http://10.10.0.11:8082;", plain)
        # A plain domain answers with whatever A says; nothing else to ask.
        self.assertNotIn("error_page 404 502 503 504", plain)

        own = self._server(config["20-servers.conf"], "own-certs.example.com")
        self.assertIn("try_files $uri @acme_peer;", own)
        self.assertIn("error_page 404 502 503 504 = @acme_backend;", own)

        peers = config["03-peers.conf"]
        self.assertIn("listen 8082;", peers)
        self.assertIn("allow 10.10.0.11;", peers)
        self.assertIn("allow 10.10.0.12;", peers)
        self.assertIn("deny  all;", peers)
        # The peer listener answers from A's webroot and never forwards again,
        # which is what stops a miss looping between nodes.
        acme_block = peers[peers.index("acme-challenge"):peers.index("location ~")]
        self.assertIn("try_files $uri =404;", acme_block)
        self.assertNotIn("proxy_pass", acme_block)

    @override_settings(NODE_PRIMARY_ADDRESS="10.10.0.11")
    def test_peer_listener_does_not_rewrite_forwarded_headers(self):
        """B's panel already overwrote X-Forwarded-For; A must keep it."""
        from apps.gateway.services import config_render
        peers = config_render()["03-peers.conf"]
        self.assertNotIn("X-Forwarded-For", peers)
        self.assertNotIn("/metrics", peers)

    def test_bad_primary_address_fails_the_render(self):
        from apps.gateway.services import PeerConfigError, config_render
        for value in ("gateway-a", "103.159.2.144"):
            with self.subTest(value=value), override_settings(NODE_PRIMARY_ADDRESS=value):
                with self.assertRaises(PeerConfigError):
                    config_render()

    @override_settings(NODE_PRIMARY_ADDRESS="10.10.0.11")
    def test_published_panel_forwards_challenges_too(self):
        from apps.certificates.services import certificate_generate_self_signed
        from apps.gateway.services import config_render
        from apps.security.models import PanelAccessPolicy
        from apps.security.services import policy_update

        panel = domain_create(name="control.example.com")
        certificate_generate_self_signed(domain=panel)
        policy_update(policy=PanelAccessPolicy.load(),
                      data={"panel_domain": "control.example.com", "is_published": True})
        self.assertIn("try_files $uri @acme_peer;", config_render()["05-panel.conf"])


class PeerChangeRedeployTests(TestCase):
    """A's allow list is part of the config, so the node set changing redeploys."""

    def setUp(self):
        from apps.security.testing import make_operator, sign_in
        self.api = APIClient()
        sign_in(self.api, user=make_operator(username="admin"))

    def _register(self):
        return self.api.post("/api/v1/nodes/", {
            "name": "gateway-b", "address": "10.10.0.12",
            "tls_fingerprint": "ab" * 32}, format="json")

    def test_no_redeploy_on_a_single_node_install(self):
        with mock.patch("apps.gateway.tasks.request_config_deploy") as deploy:
            self.assertEqual(self._register().status_code, 201)
        deploy.assert_not_called()

    @override_settings(NODE_PRIMARY_ADDRESS="10.10.0.11")
    def test_register_readdress_and_remove_redeploy(self):
        with mock.patch("apps.gateway.tasks.request_config_deploy") as deploy:
            node_id = self._register().data["id"]
            self.assertEqual(deploy.call_count, 1)

            self.api.patch(f"/api/v1/nodes/{node_id}/", {"is_enabled": False}, format="json")
            self.assertEqual(deploy.call_count, 1)

            self.api.patch(f"/api/v1/nodes/{node_id}/", {"address": "10.10.0.22"},
                           format="json")
            self.assertEqual(deploy.call_count, 2)

            self.api.delete(f"/api/v1/nodes/{node_id}/")
            self.assertEqual(deploy.call_count, 3)


def _has_openssl():
    return shutil.which("openssl") is not None and AGENT_PATH.exists()


@mock.patch("apps.gateway.services.nginx_reload", return_value=OK)
@mock.patch("apps.gateway.services.nginx_test", return_value=OK)
class RealAgentTests(TestCase):
    """The whole path: render, bundle, pinned TLS, signature, agent, files."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        if not _has_openssl():
            raise __import__("unittest").SkipTest("needs openssl and the agent source")
        cls.agent = load_agent()
        cls.tmp = Path(tempfile.mkdtemp())
        cls.node_conf = cls.tmp / "node-conf.d"
        cls.node_conf.mkdir()
        cert, key = cls.tmp / "a.crt", cls.tmp / "a.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days",
                        "1", "-subj", "/CN=agent", "-keyout", str(key), "-out", str(cert)],
                       check=True, capture_output=True)
        der = ssl.PEM_cert_to_DER_cert(cert.read_text())
        cls.fingerprint = __import__("hashlib").sha256(der).hexdigest()
        cls.secret = "z" * 64
        agent_settings = cls.agent.Settings({
            "AGENT_SECRET": cls.secret, "AGENT_BIND": "127.0.0.1:0",
            "AGENT_STATE_DIR": str(cls.tmp / "state"),
            "AGENT_ALLOWED_ROOTS": str(cls.node_conf)})
        cls.nginx_calls = []

        def fake_nginx(_settings, command):
            cls.nginx_calls.append(command)
            return True, "ok", True

        stager = cls.agent.Stager(agent_settings, nginx=fake_nginx)
        cls.server = cls.agent.AgentServer(
            ("127.0.0.1", 0), cls.agent.make_handler(agent_settings, stager,
                                                     cls.agent.NonceCache()))
        cls.agent.tls_wrap(cls.server, str(cert), str(key))
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        shutil.rmtree(cls.tmp, ignore_errors=True)
        super().tearDownClass()

    def setUp(self):
        backend = backend_create(name="api")
        instance_add(backend=backend, address="10.0.0.1", port=8080)
        domain = domain_create(name="api.example.com")
        rule_create(domain_id=domain.pk, backend_id=backend.pk)

    def register(self, **overrides):
        node = GatewayNode.objects.create(**{
            "name": "gateway-b", "address": "127.0.0.1", "port": self.port,
            "tls_fingerprint": self.fingerprint, "secret": self.secret, **overrides})
        return node

    def test_deploy_reaches_a_real_agent(self, *_):
        node = self.register()
        with override_settings(NODE_CONF_DIR=str(self.node_conf)):
            log = config_deploy()
        self.assertEqual(log.status, ConfigDeployLog.Status.DEPLOYED, log.error_output)
        self.assertIn("api.example.com",
                      (self.node_conf / "20-servers.conf").read_text())
        node.refresh_from_db()
        self.assertEqual(node.active_digest, log.bundle_digest)
        self.assertEqual(self.nginx_calls[-2:], ["test", "reload"])

    def test_wrong_pin_is_unreachable_and_sends_nothing(self, *_):
        self.register(tls_fingerprint="00" * 32)
        before = list(self.node_conf.iterdir())
        with override_settings(NODE_CONF_DIR=str(self.node_conf)):
            log = config_deploy()
        self.assertEqual(log.status, ConfigDeployLog.Status.DEPLOYED)
        self.assertIn("does not match the pinned", log.error_output)
        self.assertEqual(list(self.node_conf.iterdir()), before)

    def test_wrong_secret_is_reported_clearly(self, *_):
        self.register(secret="y" * 64)
        with override_settings(NODE_CONF_DIR=str(self.node_conf)):
            log = config_deploy()
        self.assertIn("refused the signature", log.error_output)


class ProtocolParityTests(TestCase):
    """The agent and the panel must sign and digest identically."""

    def setUp(self):
        if not AGENT_PATH.exists():
            self.skipTest("agent source not present in this image")
        self.agent = load_agent()

    def test_signature_matches(self):
        args = dict(method="post", path="/v1/stage", timestamp="1700000000",
                    nonce="n" * 32, body=b'{"a": 1}')
        self.assertEqual(protocol.signature("k" * 40, **args),
                         self.agent.signature("k" * 40, **args))

    def test_bundle_digest_matches(self):
        files = [{"path": "/b", "content_b64": base64.b64encode(b"2").decode()},
                 {"path": "/a", "content_b64": base64.b64encode(b"1").decode()}]
        self.assertEqual(protocol.bundle_digest(files), self.agent.bundle_digest(files))
