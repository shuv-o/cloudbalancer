"""
Talking to one node's agent.

TLS without a CA: the agent's self-signed certificate is pinned by its SHA-256
fingerprint, checked after the handshake and before a single byte of the
request -- which may carry private keys -- is sent. Every request is signed
with the node's secret; the agent refuses anything stale or replayed.
"""
import hashlib
import hmac
import http.client
import json
import secrets
import socket
import ssl
import time
from dataclasses import dataclass

from django.conf import settings

from apps.nodes.models import GatewayNode
from apps.nodes.protocol import signature


@dataclass
class AgentAnswer:
    ok: bool
    reachable: bool
    output: str
    data: dict


class _PinnedConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, *, fingerprint: str, timeout: float):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        # The pin below replaces chain and name checks; there is no CA.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        super().__init__(host, port, context=context, timeout=timeout)
        self.fingerprint = fingerprint.lower().replace(":", "")

    def connect(self):
        super().connect()
        der = self.sock.getpeercert(binary_form=True)
        actual = hashlib.sha256(der).hexdigest()
        if not hmac.compare_digest(actual, self.fingerprint):
            self.sock.close()
            raise ssl.SSLError(
                f"certificate fingerprint {actual} does not match the pinned "
                f"{self.fingerprint}; re-provisioned node, or not the node at all"
            )


def call(node: GatewayNode, method: str, path: str, payload: dict | None = None,
         *, timeout: float | None = None) -> AgentAnswer:
    body = json.dumps(payload).encode() if payload is not None else b""
    timestamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    headers = {
        "Content-Type": "application/json",
        "X-CB-Timestamp": timestamp,
        "X-CB-Nonce": nonce,
        "X-CB-Signature": signature(node.secret, method=method, path=path,
                                    timestamp=timestamp, nonce=nonce, body=body),
    }
    conn = _PinnedConnection(
        node.address, node.port, fingerprint=node.tls_fingerprint,
        timeout=timeout or settings.NODE_AGENT_TIMEOUT,
    )
    try:
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        raw = response.read()
    except (OSError, ssl.SSLError, http.client.HTTPException, socket.timeout) as exc:
        return AgentAnswer(False, False, f"{node.name}: {exc}", {})
    finally:
        conn.close()

    try:
        data = json.loads(raw or b"{}")
    except ValueError:
        data = {}
    if response.status == 401:
        return AgentAnswer(False, False, f"{node.name}: the agent refused the "
                           "signature -- the secret in its .env differs from the panel's, "
                           "or the clocks are more than a minute apart", data)
    if response.status != 200:
        return AgentAnswer(False, True, f"{node.name}: HTTP {response.status}: "
                           f"{data.get('error') or raw[:300]!r}", data)
    return AgentAnswer(bool(data.get("ok", True)), bool(data.get("reachable", True)),
                       str(data.get("output") or data.get("error") or ""), data)


def status(node: GatewayNode) -> AgentAnswer:
    return call(node, "GET", "/v1/status", timeout=5)


def stage(node: GatewayNode, bundle: dict) -> AgentAnswer:
    return call(node, "POST", "/v1/stage", bundle)


def commit(node: GatewayNode, bundle_id: str) -> AgentAnswer:
    return call(node, "POST", "/v1/commit", {"bundle_id": bundle_id})


def rollback(node: GatewayNode, bundle_id: str) -> AgentAnswer:
    return call(node, "POST", "/v1/rollback", {"bundle_id": bundle_id})
