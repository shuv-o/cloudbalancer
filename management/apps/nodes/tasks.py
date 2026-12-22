"""
Keeping nodes in step between deploys.

Every NODE_POLL_INTERVAL seconds: ask each node what it is serving. A node
that answers with anything other than the latest deployed bundle is brought up
to date -- by resending the same bundle when nothing has changed since, or by
a full deploy when something has (a standby must never be the only node
serving a configuration the others have not tested).
"""
import logging

from celery import shared_task
from django.core.cache import cache

from apps.alerts.models import Severity
from apps.alerts.services import alert_raise, alert_resolve, fingerprint
from apps.nodes import services
from apps.nodes.bundle import BundleError, build_bundle
from apps.routing.models import ConfigDeployLog

logger = logging.getLogger(__name__)

# The deploy lock from apps.gateway.tasks: a resend must not interleave with
# a deploy's stage/commit on the same node.
_LOCK_KEY = "gateway:deploy:lock"


def _unreachable_key(node) -> str:
    return fingerprint("node-unreachable", node.pk)


def _drift_key(node) -> str:
    return fingerprint("node-out-of-sync", node.pk)


@shared_task(name="nodes.poll")
def poll_nodes() -> dict:
    from apps.gateway.services import config_render
    from apps.gateway.tasks import request_config_deploy

    nodes = services.enabled_nodes()
    if not nodes:
        return {"nodes": 0}

    latest = (ConfigDeployLog.objects
              .filter(status=ConfigDeployLog.Status.DEPLOYED)
              .exclude(bundle_digest="").first())
    report = {"nodes": len(nodes), "unreachable": [], "resynced": [], "redeploy": False}

    lagging = []
    for node in nodes:
        answer = services.node_refresh(node=node)
        if not answer.reachable or not answer.data.get("agent_version"):
            report["unreachable"].append(node.name)
            alert_raise(
                key=_unreachable_key(node),
                title=f"Gateway node {node.name} is unreachable",
                severity=Severity.CRITICAL,
                body=answer.output,
                runbook="If this node holds the public IP, sites are down. Check the "
                        "VM, then `docker compose ps` in /opt/cloudbalancer-node.",
                labels={"node": node.name},
            )
            continue
        alert_resolve(key=_unreachable_key(node))
        if latest is None or node.active_digest != latest.bundle_digest:
            lagging.append(node)
        else:
            alert_resolve(key=_drift_key(node))

    if not lagging:
        return report

    if latest is None:
        # Nodes registered, but no deploy has ever reached one: give them the
        # current configuration the only safe way, a full deploy.
        if not _recently_failed():
            report["redeploy"] = True
            request_config_deploy()
        return report

    if not cache.add(_LOCK_KEY, True, timeout=120):
        return report  # a deploy is running; it will reach these nodes itself
    try:
        try:
            bundle = build_bundle(config_render())
        except BundleError as exc:
            logger.error("Cannot build a bundle to resync nodes: %s", exc)
            return report
        if bundle.digest != latest.bundle_digest:
            # Configuration changed since the last deploy, without one (an
            # edit whose deploy failed, a certificate renewed on disk). Deploy
            # properly: everywhere, tested everywhere.
            report["redeploy"] = True
        else:
            for node in lagging:
                if services.push_to_node(deploy=latest, node=node, bundle=bundle):
                    report["resynced"].append(node.name)
                    alert_resolve(key=_drift_key(node))
                else:
                    alert_raise(
                        key=_drift_key(node),
                        title=f"Gateway node {node.name} is out of sync",
                        severity=Severity.WARNING,
                        body=f"It could not be brought up to deploy #{latest.pk}; "
                             "see that deploy's node results.",
                        labels={"node": node.name},
                    )
    finally:
        cache.delete(_LOCK_KEY)

    if report["redeploy"]:
        if _recently_failed():
            # The last deploy was refused. Asking again every poll would
            # reload node A over and over for the same refusal; somebody has
            # to fix what the deploy log says first.
            report["redeploy"] = False
        else:
            request_config_deploy()
    return report


def _recently_failed(minutes: int = 10) -> bool:
    from datetime import timedelta

    from django.utils import timezone

    newest = ConfigDeployLog.objects.first()
    return bool(
        newest is not None
        and newest.status == ConfigDeployLog.Status.FAILED
        and newest.created_at > timezone.now() - timedelta(minutes=minutes)
    )
