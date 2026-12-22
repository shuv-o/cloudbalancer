"""
Gateway node API. Admin only: a node holds every certificate and private key
the gateway serves, and registering one decides where they are sent.

GET    /api/v1/nodes/                 nodes, and the digest they should be on
POST   /api/v1/nodes/                 register one; answers its secret, once
PATCH  /api/v1/nodes/<id>/            change address, fingerprint, enabled
DELETE /api/v1/nodes/<id>/            forget one
POST   /api/v1/nodes/<id>/check/      ask the agent now
POST   /api/v1/nodes/<id>/rotate-secret/  new secret; answers it, once
"""
import logging

from django.conf import settings
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.nodes import services
from apps.nodes.models import GatewayNode
from apps.nodes.serializers import NodeInputSerializer, NodeOutputSerializer
from apps.routing.models import ConfigDeployLog
from apps.security.roles import IsAdmin

logger = logging.getLogger(__name__)


def _expected_digest() -> str:
    latest = (ConfigDeployLog.objects.filter(status=ConfigDeployLog.Status.DEPLOYED)
              .exclude(bundle_digest="").first())
    return latest.bundle_digest if latest else ""


def _out(node, **extra) -> dict:
    data = NodeOutputSerializer(node, context={"expected_digest": _expected_digest()}).data
    data.update(extra)
    return data


def _get(node_id: int) -> GatewayNode | None:
    return GatewayNode.objects.filter(pk=node_id).first()


def _peers_changed(request) -> None:
    """
    A's peer listener allows registered node addresses only, so adding,
    readdressing or removing a node changes the config A serves.
    """
    if settings.NODE_PRIMARY_ADDRESS:
        from apps.gateway.tasks import request_config_deploy

        request_config_deploy(user_id=getattr(request.user, "id", None))


_NOT_FOUND = Response({"error": "No such node."}, status=status.HTTP_404_NOT_FOUND)


class NodeApi(APIView):
    permission_classes = [IsAdmin]

    def get(self, request):
        expected = _expected_digest()
        return Response({
            "expected_digest": expected,
            "nodes": NodeOutputSerializer(GatewayNode.objects.all(), many=True,
                                          context={"expected_digest": expected}).data,
        })

    def post(self, request):
        serializer = NodeInputSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        if GatewayNode.objects.filter(name=serializer.validated_data["name"]).exists():
            return Response({"name": ["A node with this name exists."]},
                            status=status.HTTP_400_BAD_REQUEST)
        node, secret = services.node_create(**serializer.validated_data)
        logger.info("%s registered gateway node %s", request.user, node.name)
        _peers_changed(request)
        return Response(_out(node, secret=secret), status=status.HTTP_201_CREATED)


class NodeDetailApi(APIView):
    permission_classes = [IsAdmin]

    def patch(self, request, node_id: int):
        node = _get(node_id)
        if node is None:
            return _NOT_FOUND
        serializer = NodeInputSerializer(data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        readdressed = (
            "address" in serializer.validated_data
            and serializer.validated_data["address"] != node.address
        )
        for field, value in serializer.validated_data.items():
            setattr(node, field, value)
        node.save()
        if readdressed:
            _peers_changed(request)
        return Response(_out(node))

    def delete(self, request, node_id: int):
        node = _get(node_id)
        if node is None:
            return _NOT_FOUND
        name = node.name
        node.delete()
        logger.info("%s removed gateway node %s", request.user, name)
        _peers_changed(request)
        return Response(status=status.HTTP_204_NO_CONTENT)


class NodeCheckApi(APIView):
    permission_classes = [IsAdmin]

    def post(self, request, node_id: int):
        node = _get(node_id)
        if node is None:
            return _NOT_FOUND
        answer = services.node_refresh(node=node)
        return Response(_out(node, reachable=answer.reachable, output=answer.output))


class NodeRotateSecretApi(APIView):
    permission_classes = [IsAdmin]

    def post(self, request, node_id: int):
        node = _get(node_id)
        if node is None:
            return _NOT_FOUND
        secret = services.node_rotate_secret(node=node)
        logger.info("%s rotated the secret of gateway node %s", request.user, node.name)
        return Response(_out(node, secret=secret))
