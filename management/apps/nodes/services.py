"""
Node services: registering nodes, and the remote half of a deploy.

A deploy with nodes registered is two-phase:

    stage   every node writes the bundle and runs `nginx -t`
    commit  every node reloads

and the rule that decides everything else is:

  * A node that **refuses** (its `nginx -t` or reload fails) fails the deploy,
    and every node -- A included -- goes back to what it was serving. The
    bundle is byte-identical everywhere, so a refusal means that node differs
    in a way that would make it serve something else after a failover.
  * A node that is **unreachable** is skipped. Refusing to deploy while a
    standby is powered off would make every settings change wait on the
    machine nobody is looking at. It is marked out of sync, an alert fires,
    and `nodes.poll` brings it up to date when it answers again.

HTTP calls run in parallel threads; every database write happens here, in the
calling thread.
"""
import logging
import secrets
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from django.db import transaction
from django.utils import timezone

from apps.nodes import client
from apps.nodes.bundle import Bundle
from apps.nodes.models import GatewayNode, NodeDeployResult

logger = logging.getLogger(__name__)

Status = NodeDeployResult.Status


def enabled_nodes() -> list[GatewayNode]:
    return list(GatewayNode.objects.filter(is_enabled=True))


def new_secret() -> str:
    return secrets.token_urlsafe(48)


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

@transaction.atomic
def node_create(*, name: str, address: str, port: int, tls_fingerprint: str,
                is_enabled: bool = True) -> tuple[GatewayNode, str]:
    secret = new_secret()
    node = GatewayNode.objects.create(
        name=name, address=address, port=port, tls_fingerprint=tls_fingerprint,
        secret=secret, is_enabled=is_enabled,
    )
    return node, secret


def node_rotate_secret(*, node: GatewayNode) -> str:
    secret = new_secret()
    node.secret = secret
    node.save(update_fields=["secret", "updated_at"])
    return secret


def node_refresh(*, node: GatewayNode) -> client.AgentAnswer:
    """Ask the agent what it is serving, and remember the answer."""
    answer = client.status(node)
    if answer.reachable and answer.data.get("agent_version"):
        node.last_seen_at = timezone.now()
        node.last_error = ""
        node.active_digest = answer.data.get("active_digest", "")
        node.agent_version = str(answer.data.get("agent_version", ""))
    else:
        node.last_error = answer.output[:2000]
    node.save(update_fields=["last_seen_at", "last_error", "active_digest",
                             "agent_version", "updated_at"])
    return answer


# ---------------------------------------------------------------------------
# Deploy, remote half
# ---------------------------------------------------------------------------

@dataclass
class RemoteOutcome:
    ok: list[GatewayNode] = field(default_factory=list)
    refused: list[tuple[GatewayNode, str]] = field(default_factory=list)
    unreachable: list[tuple[GatewayNode, str]] = field(default_factory=list)

    def refusal_message(self, verb: str) -> str:
        lines = [f"Node {node.name} {verb}:\n{output}" for node, output in self.refused]
        return "\n\n".join(lines)


def _parallel(nodes: list[GatewayNode], call) -> list[tuple[GatewayNode, client.AgentAnswer]]:
    if not nodes:
        return []
    with ThreadPoolExecutor(max_workers=min(8, len(nodes))) as pool:
        return list(zip(nodes, pool.map(call, nodes)))


def _record(deploy, node: GatewayNode, status: str, output: str) -> None:
    NodeDeployResult.objects.update_or_create(
        deploy=deploy, node_name=node.name,
        defaults={"node": node, "status": status, "output": output[:8000]},
    )


def _seen(node: GatewayNode, error: str = "") -> None:
    if error:
        node.last_error = error[:2000]
        node.save(update_fields=["last_error", "updated_at"])
    else:
        node.last_seen_at = timezone.now()
        node.last_error = ""
        node.save(update_fields=["last_seen_at", "last_error", "updated_at"])


def stage_on_nodes(*, deploy, nodes: list[GatewayNode], bundle: Bundle) -> RemoteOutcome:
    outcome = RemoteOutcome()
    payload = bundle.payload()
    for node, answer in _parallel(nodes, lambda n: client.stage(n, payload)):
        if answer.ok:
            outcome.ok.append(node)
            _record(deploy, node, Status.STAGED, answer.output)
            _seen(node)
        elif answer.reachable:
            outcome.refused.append((node, answer.output))
            _record(deploy, node, Status.REFUSED, answer.output)
            _seen(node)
        else:
            outcome.unreachable.append((node, answer.output))
            _record(deploy, node, Status.UNREACHABLE, answer.output)
            _seen(node, answer.output)
    return outcome


def commit_on_nodes(*, deploy, nodes: list[GatewayNode], bundle: Bundle) -> RemoteOutcome:
    outcome = RemoteOutcome()
    for node, answer in _parallel(nodes, lambda n: client.commit(n, bundle.bundle_id)):
        if answer.ok:
            outcome.ok.append(node)
            _record(deploy, node, Status.COMMITTED, answer.output)
            node.active_digest = bundle.digest
            node.save(update_fields=["active_digest", "updated_at"])
            _seen(node)
        elif answer.reachable:
            # The agent has already put its own files back.
            outcome.refused.append((node, answer.output))
            _record(deploy, node, Status.COMMIT_FAILED, answer.output)
        else:
            # Staged and tested, but we cannot tell whether it reloaded. The
            # agent rolls an uncommitted stage back on its own after its TTL;
            # nodes.poll will find it out of sync and resend.
            outcome.unreachable.append((node, answer.output))
            _record(deploy, node, Status.UNREACHABLE, answer.output)
            _seen(node, answer.output)
    return outcome


def rollback_on_nodes(*, deploy, nodes: list[GatewayNode], bundle: Bundle) -> None:
    for node, answer in _parallel(nodes, lambda n: client.rollback(n, bundle.bundle_id)):
        if answer.ok:
            _record(deploy, node, Status.ROLLED_BACK, answer.output)
        else:
            logger.error("Node %s could not roll back bundle %s: %s",
                         node.name, bundle.bundle_id, answer.output)
            _record(deploy, node, Status.UNREACHABLE,
                    f"Rollback failed: {answer.output}. The agent will undo an "
                    "uncommitted stage itself after its TTL.")


def push_to_node(*, deploy, node: GatewayNode, bundle: Bundle) -> bool:
    """Bring one lagging node up to an already-deployed bundle."""
    staged = stage_on_nodes(deploy=deploy, nodes=[node], bundle=bundle)
    if not staged.ok:
        return False
    committed = commit_on_nodes(deploy=deploy, nodes=[node], bundle=bundle)
    return bool(committed.ok)
