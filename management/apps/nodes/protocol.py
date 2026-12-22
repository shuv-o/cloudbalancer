"""
The agent's wire protocol, panel side.

A copy of three functions in gateway/agent/cloudbalancer_agent.py, which has
no dependencies and cannot import this. test_protocol.py checks the two agree,
because a mismatch would not fail loudly: it would make every node refuse
every deploy as unauthorised.
"""
import base64
import hashlib
import hmac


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
