import re

from rest_framework import serializers

from apps.nodes.models import GatewayNode, NodeDeployResult

_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")


class NodeInputSerializer(serializers.Serializer):
    name = serializers.RegexField(r"^[a-z0-9][a-z0-9-]{0,62}$", max_length=63, error_messages={
        "invalid": "Lowercase letters, digits and hyphens, e.g. gateway-b."})
    address = serializers.IPAddressField()
    port = serializers.IntegerField(min_value=1, max_value=65535, default=8443)
    tls_fingerprint = serializers.CharField(max_length=128)
    is_enabled = serializers.BooleanField(default=True)

    def validate_tls_fingerprint(self, value: str) -> str:
        value = value.strip().lower().replace(":", "")
        if not _FINGERPRINT.match(value):
            raise serializers.ValidationError(
                "A SHA-256 fingerprint: 64 hex characters, colons optional, as "
                "provision-node.sh prints it.")
        return value

    def validate_address(self, value: str) -> str:
        import ipaddress
        if not ipaddress.ip_address(value).is_private:
            raise serializers.ValidationError(
                "Use the node's private address. The agent accepts certificates and "
                "keys and must never be reached over the public network.")
        return value


class NodeOutputSerializer(serializers.ModelSerializer):
    in_sync = serializers.SerializerMethodField()

    class Meta:
        model = GatewayNode
        fields = ["id", "name", "address", "port", "tls_fingerprint", "is_enabled",
                  "last_seen_at", "last_error", "active_digest", "agent_version",
                  "in_sync", "created_at", "updated_at"]

    def get_in_sync(self, obj) -> bool | None:
        expected = self.context.get("expected_digest")
        if not expected:
            return None
        return obj.active_digest == expected


class NodeDeployResultSerializer(serializers.ModelSerializer):
    status_label = serializers.CharField(source="get_status_display", read_only=True)

    class Meta:
        model = NodeDeployResult
        fields = ["node_name", "status", "status_label", "output", "updated_at"]
