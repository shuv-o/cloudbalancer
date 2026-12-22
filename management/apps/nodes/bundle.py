"""
What a node needs in order to serve exactly what node A serves.

The rendered config files, and every file they name that lives in a store the
panel manages: certificates, keys, OCSP chains, client CAs. Paths are taken
from the rendered config itself rather than from the database, so a directive
added to a template later is shipped without anyone remembering to list it.

Anything a directive names outside those stores (the system CA bundle, the
error-page snippet) is part of the gateway image and is the same everywhere.
"""
import base64
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

from django.conf import settings

from apps.nodes.protocol import bundle_digest

_FILE_DIRECTIVES = re.compile(
    r"^\s*(?:ssl_certificate|ssl_certificate_key|ssl_trusted_certificate|"
    r"ssl_client_certificate|proxy_ssl_trusted_certificate|ssl_crl|"
    r"proxy_ssl_certificate|proxy_ssl_certificate_key)\s+\"?([^\";\s]+)\"?\s*;",
    re.MULTILINE,
)


class BundleError(Exception):
    pass


@dataclass
class Bundle:
    bundle_id: str
    digest: str
    files: list[dict]

    def payload(self) -> dict:
        return {"bundle_id": self.bundle_id, "digest": self.digest, "files": self.files}

    @property
    def paths(self) -> list[str]:
        return [f["path"] for f in self.files]


def referenced_paths(configs: dict[str, str]) -> list[str]:
    found = set()
    for content in configs.values():
        found.update(_FILE_DIRECTIVES.findall(content))
    # Variables ($ssl_server_name certificates) cannot be shipped by name.
    return sorted(p for p in found if "$" not in p)


def _shipped_roots() -> list[Path]:
    return [Path(p) for p in settings.NODE_BUNDLE_ROOTS]


def _under(path: Path, roots: list[Path]) -> bool:
    return any(root == path or root in path.parents for root in roots)


def build_bundle(configs: dict[str, str]) -> Bundle:
    conf_dir = Path(settings.NODE_CONF_DIR)
    files = [
        _entry(str(conf_dir / name), content.encode(), 0o644)
        for name, content in sorted(configs.items())
    ]

    roots = _shipped_roots()
    for raw in referenced_paths(configs):
        path = Path(raw)
        if not _under(path, roots):
            continue
        try:
            content = path.read_bytes()  # follows Let's Encrypt's live/ links
        except OSError as exc:
            raise BundleError(
                f"{raw} is named in the configuration but cannot be read here "
                f"to send to the other nodes: {exc}"
            ) from exc
        is_key = raw.endswith(("privkey.pem", ".key")) or "_key" in raw
        files.append(_entry(raw, content, 0o600 if is_key else 0o644))

    return Bundle(bundle_id=uuid.uuid4().hex, digest=bundle_digest(files), files=files)


def _entry(path: str, content: bytes, mode: int) -> dict:
    return {"path": path, "content_b64": base64.b64encode(content).decode(), "mode": mode}
