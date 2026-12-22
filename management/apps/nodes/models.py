"""
Gateway nodes other than this one.

Node A -- the machine the panel runs on -- is not a row here. It is configured
through the shared volume exactly as before, so an installation with no nodes
registered behaves the way it always has. Each row is a gateway the panel
reaches over the private network through its agent (gateway/agent/).
"""
from django.db import models

from common.secrets import EncryptedTextField


class GatewayNode(models.Model):
    name = models.CharField(max_length=63, unique=True)
    address = models.GenericIPAddressField(
        help_text="Private address the agent listens on. Never a public one.",
    )
    port = models.PositiveIntegerField(default=8443)
    tls_fingerprint = models.CharField(
        max_length=64,
        help_text="SHA-256 of the agent's TLS certificate, as provision-node.sh prints it.",
    )
    # Shared with the agent, encrypted at rest. Shown once, when created or
    # rotated, so it can be pasted into the node's .env.
    secret = EncryptedTextField()

    is_enabled = models.BooleanField(
        default=True,
        help_text="Disabled nodes are left out of deploys and status checks.",
    )

    # Last thing the agent told us. A node is in sync when its active digest
    # is the digest of the most recent successful deploy.
    last_seen_at = models.DateTimeField(null=True, blank=True)
    last_error = models.TextField(blank=True, default="")
    active_digest = models.CharField(max_length=64, blank=True, default="")
    agent_version = models.CharField(max_length=20, blank=True, default="")

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return f"{self.name} ({self.address})"


class NodeDeployResult(models.Model):
    """What one node did with one deploy."""

    class Status(models.TextChoices):
        STAGED = "staged", "Staged (nginx -t passed)"
        REFUSED = "refused", "Refused (nginx -t failed)"
        UNREACHABLE = "unreachable", "Unreachable"
        COMMITTED = "committed", "Serving"
        COMMIT_FAILED = "commit_failed", "Reload failed"
        ROLLED_BACK = "rolled_back", "Rolled back"

    deploy = models.ForeignKey(
        "routing.ConfigDeployLog", on_delete=models.CASCADE, related_name="node_results",
    )
    node = models.ForeignKey(GatewayNode, on_delete=models.SET_NULL, null=True)
    # Kept when the node is deleted, so old deploys still say where they went.
    node_name = models.CharField(max_length=63)
    status = models.CharField(max_length=20, choices=Status.choices)
    output = models.TextField(blank=True, default="")
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["node_name"]
        constraints = [
            models.UniqueConstraint(fields=["deploy", "node_name"], name="one_result_per_node"),
        ]

    def __str__(self) -> str:
        return f"{self.node_name}: {self.status} (deploy #{self.deploy_id})"
