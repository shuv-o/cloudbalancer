"""
Gateway services — render the Nginx config from the database, test it, and
reload.

The whole control plane exists to produce three files. Django is never in the
request path; it writes configuration and sends a signal, and Nginx does the
rest. That separation is what keeps the gateway's added latency a function of
Nginx alone.

Deploy is a five-step pipeline with a rollback at each failure point:

    render -> back up -> write -> nginx -t -> reload

A configuration that fails `nginx -t` is restored from the backup before Nginx
ever sees it, so a bad rule in the control panel cannot take the gateway down.
"""
import hashlib
import ipaddress
import logging
import shutil
import subprocess
import time
import uuid
from datetime import datetime
from pathlib import Path

from django.conf import settings
from django.utils import timezone
from jinja2 import Environment, FileSystemLoader

from apps.gateway.nginx_values import comment as nginx_comment
from apps.gateway.nginx_values import quoted as nginx_quoted
from apps.gateway.ocsp import has_ocsp_responder

from apps.backends.models import Backend
from apps.domains.models import Domain
from apps.nodes import services as node_services
from apps.nodes.bundle import build_bundle
from apps.routing.models import ConfigDeployLog, RoutingRule
from common.types import CachePurgeResult, NginxTestResult

logger = logging.getLogger(__name__)

_TEMPLATE_DIR = Path(__file__).resolve().parent / "templates" / "nginx"
_jinja_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATE_DIR)),
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)

# Operator-supplied strings are interpolated into a configuration file, so they
# need escaping at the boundary the way template input does. Autoescaping is no
# help here: it escapes for HTML, and the grammar being written is Nginx's.
_jinja_env.filters["nginx_quoted"] = nginx_quoted
_jinja_env.filters["nginx_comment"] = nginx_comment

# Files this system owns. Anything else in conf.d is left alone, so an
# operator can drop in a hand-written block without it being deleted.
MANAGED_FILES = (
    "00-maps.conf",
    "03-peers.conf",
    "05-panel.conf",
    "10-upstreams.conf",
    "20-servers.conf",
)


def _conf_dir() -> Path:
    return Path(settings.NGINX_CONF_DIR)


def _backup_dir() -> Path:
    backup_dir = _conf_dir() / ".backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    return backup_dir


# ---------------------------------------------------------------------------
# Cache key construction
# ---------------------------------------------------------------------------

def _cache_key_suffix(headers: list[str]) -> str:
    """
    Turn the route's keyed headers into the tail of its proxy_cache_key.

    Accept-Encoding goes through the normalising map rather than in raw: the
    same three encodings arrive spelled dozens of ways, and keying on the raw
    string splits one cached object into one entry per client.
    """
    parts = []
    for header in headers or []:
        normalised = header.strip().lower()
        if not normalised:
            continue
        if normalised == "accept-encoding":
            parts.append("$encoding_key")
        else:
            parts.append("$http_" + normalised.replace("-", "_"))
    return "".join(parts)


def cache_key_for(
    *,
    scheme: str,
    host: str,
    uri: str,
    method: str = "GET",
    suffix: str = "",
) -> str:
    """Rebuild the exact string Nginx hashes, so we can find a cached entry."""
    return f"{scheme}{host}{method}{uri}{suffix}"


def cache_path_for_key(*, key: str) -> Path:
    """
    Locate a cached entry on disk.

    Nginx stores each entry at a path derived from the MD5 of its cache key,
    split by the `levels=1:2` setting in nginx.conf. Deriving the path is how
    this gateway purges a single URL without the commercial purge module or a
    custom Nginx build.
    """
    digest = hashlib.md5(key.encode("utf-8")).hexdigest()
    return Path(settings.NGINX_CACHE_DIR) / digest[-1] / digest[-3:-1] / digest


# ---------------------------------------------------------------------------
# Template context
# ---------------------------------------------------------------------------

def _rule_context(rule: RoutingRule) -> dict:
    header_routes = [
        hr for hr in rule.header_routes.all()
        if hr.is_active and hr.backend.is_active
    ]
    return {
        "slug": rule.slug,
        "nginx_location": rule.nginx_location,
        "match_type": rule.match_type,
        "match_value": rule.match_value,
        "priority": rule.priority,
        "backend_name": rule.backend.name,
        "upstream_name": rule.backend.upstream_name,
        "scheme": rule.backend.scheme,
        "tls_verify": rule.backend.tls_verify,
        "tls_trusted_ca_path": rule.backend.tls_trusted_ca_path,
        # Blank means "forward whatever the client asked for", which is what a
        # backend router needs to match its own rules.
        "tls_server_name": rule.backend.tls_server_name or "$host",
        "cache_enabled": rule.cache_enabled,
        "cache_mode": rule.cache_mode,
        "cache_ttl": rule.cache_ttl,
        "cache_min_uses": rule.cache_min_uses,
        "cache_ignore_query_string": rule.cache_ignore_query_string,
        "cache_bypass_auth": rule.cache_bypass_auth,
        "cache_ignore_upstream_control": rule.cache_ignore_upstream_control,
        "browser_cache_static": rule.browser_cache_static,
        "cache_key_suffix": _cache_key_suffix(rule.cache_key_headers),
        "strip_prefix": rule.strip_prefix,
        "custom_headers": rule.custom_headers or {},
        "proxy_buffering": rule.proxy_buffering,
        "proxy_read_timeout": rule.proxy_read_timeout,
        "max_upload_mb": rule.max_upload_mb,
        "rate_limit_enabled": rule.rate_limit_enabled,
        "rate_limit_rps": rule.rate_limit_rps,
        "rate_limit_burst": rule.rate_limit_burst,
        "header_routes": [
            {
                "header_value": hr.header_value,
                "upstream_name": hr.backend.upstream_name,
                "description": hr.description,
            }
            for hr in header_routes
        ],
        "header_name": header_routes[0].header_name if header_routes else "",
        "header_variable": header_routes[0].nginx_variable if header_routes else "",
    }


def _active_rules_by_domain() -> dict[int, list[dict]]:
    """
    Every deployable rule, grouped by domain.

    A rule is deployable when it, its domain, and its backend are all active,
    and the backend has at least one instance to send traffic to. A rule
    pointing at an empty upstream would fail `nginx -t`, so it is dropped here
    rather than breaking the whole deploy.
    """
    backends_with_instances = set(
        Backend.objects
        .filter(is_active=True, instances__is_active=True)
        .values_list("id", flat=True)
    )

    grouped: dict[int, list[dict]] = {}
    rules = (
        RoutingRule.objects
        .filter(is_active=True, backend__is_active=True, domain__is_active=True)
        .select_related("domain", "backend")
        .prefetch_related("header_routes__backend")
        .order_by("domain_id", "priority", "match_value")
    )
    for rule in rules:
        if rule.backend_id not in backends_with_instances:
            logger.warning(
                "Skipping rule %s: backend '%s' has no active instances",
                rule, rule.backend.name,
            )
            continue
        grouped.setdefault(rule.domain_id, []).append(_rule_context(rule))
    return grouped


def _protection_context() -> dict:
    """Per-address limits, as the templates want them."""
    from apps.security.models import TrafficProtectionPolicy

    policy = TrafficProtectionPolicy.load()
    return {
        "enabled": policy.enabled,
        "per_ip_connections": policy.per_ip_connections,
        "per_ip_requests_per_second": policy.per_ip_requests_per_second,
        "per_ip_burst": policy.per_ip_burst,
    }


def _blocked_addresses() -> list[dict]:
    """
    Addresses to refuse, skipping any whose block has expired.

    Expiry is applied here rather than by a scheduled cleanup, so a block that
    has run out stops being enforced at the next deploy whether or not anything
    swept the table.
    """
    from apps.security.models import BlockedAddress, TrafficProtectionPolicy

    if not TrafficProtectionPolicy.load().denylist_enabled:
        return []

    now = timezone.now()
    return [
        {"cidr": entry.cidr, "note": entry.note}
        for entry in BlockedAddress.objects.all()
        if entry.expires_at is None or entry.expires_at > now
    ]


class PeerConfigError(ValueError):
    """NODE_PRIMARY_ADDRESS is set to something that is not an address."""


def _peer_context() -> dict | None:
    """
    How nodes reach A, or None on a single-node install.

    The same config is pushed to every node, so this cannot say "am I A". It
    does not need to: every node, A included, forwards a challenge it has no
    file for to A's peer listener, which answers from A's webroot only and
    never forwards again. On A that is one extra local hop on a miss; on B
    and C it is the only way to see a token certbot wrote on A.
    """
    raw = settings.NODE_PRIMARY_ADDRESS
    if not raw:
        return None
    try:
        primary = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise PeerConfigError(
            f"NODE_PRIMARY_ADDRESS is {raw!r}, which is not an IP address. "
            "Set it to node A's private address, or leave it empty."
        ) from exc
    if not primary.is_private:
        raise PeerConfigError(
            f"NODE_PRIMARY_ADDRESS {raw} is public. The peer listener trusts "
            "forwarded headers, so it must only be reachable on the private network."
        )

    from apps.nodes.models import GatewayNode

    port = int(settings.NODE_PEER_PORT)
    host = f"[{primary}]" if primary.version == 6 else str(primary)
    peers = sorted(
        {str(primary)} | set(GatewayNode.objects.values_list("address", flat=True))
    )
    return {"origin": f"{host}:{port}", "port": port, "allow": peers}


def render_peers(*, peer: dict | None) -> str:
    """A's private listener for the other nodes; empty on a single node."""
    return _jinja_env.get_template("03-peers.conf.j2").render(
        peer=peer,
        acme_webroot=settings.ACME_WEBROOT_DIR,
    )


def render_maps(*, rules_by_domain: dict[int, list[dict]], domains: dict[int, Domain]) -> str:
    """Render the shared http-context file: maps, limits and the blocklist."""
    rate_limited, header_routed = [], []

    for domain_id, rules in rules_by_domain.items():
        for rule in rules:
            if rule["rate_limit_enabled"]:
                rate_limited.append(rule)
            if rule["header_routes"]:
                header_routed.append({
                    **rule,
                    "domain_name": domains[domain_id].name,
                    "default_upstream": rule["upstream_name"],
                })

    return _jinja_env.get_template("00-maps.conf.j2").render(
        rate_limited_rules=rate_limited,
        header_routed_rules=header_routed,
        protection=_protection_context(),
        blocked_addresses=_blocked_addresses(),
    )


def render_panel(*, peer: dict | None = None) -> str:
    """
    Render the control panel's own server block.

    Driven by the access policy rather than by routing rules, so a mistake in a
    route can never change how the panel is reached. If the policy is not
    published, or the hostname has no certificate, this renders to nothing and
    the panel stays on the loopback listener in default.conf -- which is never
    generated and therefore always works.
    """
    from apps.security.models import PanelAccessPolicy

    policy = PanelAccessPolicy.load()
    context = {"is_published": False}

    if policy.is_published and policy.panel_domain:
        domain = (
            Domain.objects
            .filter(name=policy.panel_domain, is_active=True)
            .select_related("certificate")
            .first()
        )

        # Publishing over plain HTTP would expose the panel's session cookie to
        # anyone on the path, and that cookie controls every domain here. The
        # policy refuses to save in that state; this is the second check, for
        # the case where a certificate was deleted afterwards.
        if domain and domain.ssl_enabled and domain.ssl_cert_path and domain.ssl_key_path:
            certificate = getattr(domain, "certificate", None)
            context = {
                "is_published": True,
                "domain": domain.name,
                "cert_path": domain.ssl_cert_path,
                "key_path": domain.ssl_key_path,
                "ocsp_chain_path": (
                    certificate.chain_path
                    if certificate and has_ocsp_responder(domain.ssl_cert_path)
                    else ""
                ),
                "allowlist": policy.normalised_allowlist,
                "require_mtls": policy.require_mtls,
                "mtls_ca_path": policy.mtls_ca_path,
                "hsts_seconds": policy.hsts_seconds,
                "login_rate_per_minute": policy.login_rate_per_minute,
                "api_rate_per_second": policy.api_rate_per_second,
                "api_burst": max(policy.api_rate_per_second * 2, 20),
                "expose_django_admin": policy.expose_django_admin,
            }
        else:
            logger.warning(
                "Panel is marked published at %s but has no usable certificate; "
                "keeping it on the loopback listener only.",
                policy.panel_domain,
            )

    return _jinja_env.get_template("05-panel.conf.j2").render(
        panel=context,
        acme_webroot=settings.ACME_WEBROOT_DIR,
        peer=peer,
    )


def render_upstreams() -> str:
    """Render one upstream block per active backend that has instances."""
    backends = []
    for backend in Backend.objects.filter(is_active=True).prefetch_related("instances"):
        instances = list(backend.instances.filter(is_active=True))
        if not instances:
            continue
        backends.append({
            "name": backend.name,
            "upstream_name": backend.upstream_name,
            "lb_method": backend.lb_method,
            "keepalive_connections": backend.keepalive_connections,
            "keepalive_requests": backend.keepalive_requests,
            "keepalive_timeout": backend.keepalive_timeout,
            "instances": instances,
            "serving_count": sum(1 for i in instances if not i.is_draining),
            "total_count": len(instances),
        })

    return _jinja_env.get_template("10-upstreams.conf.j2").render(backends=backends)


def render_servers(
    *, rules_by_domain: dict[int, list[dict]], domains: dict[int, Domain],
    peer: dict | None = None,
) -> str:
    """Render one server block per active domain, plus a TLS block if certified."""
    from apps.security.models import PanelAccessPolicy

    policy = PanelAccessPolicy.load()
    panel_hostname = policy.panel_domain if policy.is_published else None

    domain_contexts = []

    for domain in domains.values():
        # The panel renders its own hardened block in 05-panel.conf. Emitting a
        # second server block for the same name would make which one wins a
        # matter of file order.
        if panel_hostname and domain.name == panel_hostname:
            continue

        rules = rules_by_domain.get(domain.id, [])
        certificate = getattr(domain, "certificate", None)
        ssl_ready = bool(
            domain.ssl_enabled and domain.ssl_cert_path and domain.ssl_key_path
        )

        # Challenges fall through to whichever backend serves the widest
        # path, which is the one a router like Traefik sits behind. Without a
        # route there is nowhere to fall through to, so passthrough is simply
        # inactive until one exists.
        fallback = rules[-1] if rules else None

        domain_contexts.append({
            "name": domain.name,
            "slug": domain.slug,
            "ssl_enabled": ssl_ready,
            "ssl_cert_path": domain.ssl_cert_path,
            "ssl_key_path": domain.ssl_key_path,
            "ocsp_chain_path": (
                certificate.chain_path
                if certificate and has_ocsp_responder(domain.ssl_cert_path)
                else ""
            ),
            "cert_issuer_label": (
                certificate.get_issuer_display() if certificate else "manual configuration"
            ),
            "force_ssl_redirect": domain.force_ssl_redirect,
            "acme_challenge_passthrough": bool(
                domain.acme_challenge_passthrough and fallback
            ),
            "acme_upstream": fallback["upstream_name"] if fallback else "",
            # The same scheme the backend's own traffic uses. Hardcoding http
            # here would send a plaintext request to a backend listening on
            # 443, which fails at the TLS handshake rather than at anything
            # resembling the actual problem.
            "acme_scheme": fallback["scheme"] if fallback else "http",
            "rules": rules,
            "has_root_rule": any(
                r["match_value"] == "/" and r["match_type"] == RoutingRule.MatchType.PATH_PREFIX
                for r in rules
            ),
        })

    return _jinja_env.get_template("20-servers.conf.j2").render(
        domains=domain_contexts,
        acme_webroot=settings.ACME_WEBROOT_DIR,
        peer=peer,
        protection=_protection_context(),
        blocked_addresses=_blocked_addresses(),
    )


def config_render() -> dict[str, str]:
    """Render every managed config file from current database state."""
    domains = {
        d.id: d
        for d in Domain.objects.filter(is_active=True).select_related("certificate")
    }
    rules_by_domain = _active_rules_by_domain()
    peer = _peer_context()

    return {
        "00-maps.conf": render_maps(rules_by_domain=rules_by_domain, domains=domains),
        "03-peers.conf": render_peers(peer=peer),
        "05-panel.conf": render_panel(peer=peer),
        "10-upstreams.conf": render_upstreams(),
        "20-servers.conf": render_servers(
            rules_by_domain=rules_by_domain, domains=domains, peer=peer,
        ),
    }


def config_render_combined() -> str:
    """One annotated string of the whole config, for preview and audit."""
    return "\n".join(
        f"# ===== {name} =====\n{content}"
        for name, content in config_render().items()
    )


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------

def config_write(configs: dict[str, str]) -> list[Path]:
    """Write rendered configs into the directory Nginx includes."""
    conf_dir = _conf_dir()
    conf_dir.mkdir(parents=True, exist_ok=True)

    written = []
    for filename, content in configs.items():
        path = conf_dir / filename
        path.write_text(content, encoding="utf-8")
        written.append(path)
        logger.info("Wrote %s (%d bytes)", path, len(content))
    return written


def config_backup() -> Path:
    """Snapshot the managed files so a failed test can be undone."""
    conf_dir = _conf_dir()
    backup_path = _backup_dir() / datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    backup_path.mkdir(parents=True, exist_ok=True)

    for name in MANAGED_FILES:
        source = conf_dir / name
        if source.exists():
            shutil.copy2(source, backup_path / name)

    _prune_backups()
    return backup_path


def _prune_backups(keep: int = 20) -> None:
    backups = sorted(_backup_dir().iterdir(), reverse=True)
    for stale in backups[keep:]:
        shutil.rmtree(stale, ignore_errors=True)


def config_restore(backup_path: Path) -> None:
    """Put the managed files back as they were before the failed deploy."""
    conf_dir = _conf_dir()

    for name in MANAGED_FILES:
        restored = backup_path / name
        current = conf_dir / name
        if restored.exists():
            shutil.copy2(restored, current)
        elif current.exists():
            # The file did not exist before this deploy, so remove it again.
            current.unlink()

    logger.info("Restored config from %s", backup_path)


# ---------------------------------------------------------------------------
# Nginx control
# ---------------------------------------------------------------------------

def _nginx_via_control_dir(
    command: str, *, timeout: int
) -> tuple[bool, str, bool] | None:
    """
    Ask the watcher in the Nginx container to run one of two fixed commands.

    Returns None when there is no control directory, so the caller can fall
    back to running Nginx directly -- which is what happens outside Compose,
    and in tests.

    This replaced `docker exec`, which required mounting /var/run/docker.sock
    into the management container. That socket is the Docker API with no
    authorisation in front of it: anything able to write to it can start a
    container with the host's root filesystem mounted. The panel needed
    exactly two commands, so it now has exactly two commands instead of a
    general-purpose way to run anything as root on the host.
    """
    control = Path(settings.NGINX_CONTROL_DIR)
    requests = control / "requests"
    results = control / "results"

    if not control.is_dir():
        return None

    request_id = f"{uuid.uuid4().hex}"
    try:
        requests.mkdir(parents=True, exist_ok=True)
        results.mkdir(parents=True, exist_ok=True)

        # Written beside and renamed in: the watcher polls this directory, and
        # must never read a request that is still being written.
        partial = requests / f".{request_id}.partial"
        partial.write_text(command)
        partial.rename(requests / request_id)
    except OSError as exc:
        logger.warning("Could not write an Nginx control request: %s", exc)
        return None

    answer = results / request_id
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if answer.exists():
            try:
                body = answer.read_text()
            except OSError:
                time.sleep(0.05)
                continue
            finally:
                answer.unlink(missing_ok=True)

            code, _, output = body.partition("\n")
            return code.strip() == "0", output.strip(), True
        time.sleep(0.1)

    # Leave the request in place. The watcher may still be working, and the
    # alternative -- cleaning up and falling through to a direct call -- would
    # run the same command twice.
    return False, (
        f"Nginx did not answer '{command}' within {timeout}s. The container "
        "may be stopped, or its reload watcher may not be running."
    ), False


def _nginx_direct(args: list[str], *, timeout: int) -> tuple[bool, str, bool]:
    """Run Nginx here, for a deployment that is not split across containers."""
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return False, "nginx is not installed here and no control directory exists", False
    except subprocess.TimeoutExpired:
        return False, f"{' '.join(args)} timed out after {timeout}s", False
    return result.returncode == 0, (result.stdout + result.stderr).strip(), True


def nginx_test() -> NginxTestResult:
    """Check the configuration before Nginx is asked to load it."""
    answer = _nginx_via_control_dir("test", timeout=settings.NGINX_CONTROL_TIMEOUT)
    if answer is None:
        answer = _nginx_direct(["nginx", "-t"], timeout=settings.NGINX_CONTROL_TIMEOUT)

    success, output, reachable = answer
    logger.info(
        "nginx -t: %s", "ok" if success else ("failed" if reachable else "unreachable")
    )
    return NginxTestResult(success=success, output=output, reachable=reachable)


def nginx_reload() -> NginxTestResult:
    """
    Reload gracefully: new workers take new connections, old ones drain.

    Not free. Fresh workers start with empty upstream keepalive pools, so a
    reload costs a short burst of TCP handshakes. That is why deploys are
    coalesced rather than run per edit.

    The watcher runs `nginx -t` before signalling. `nginx -s reload` on a
    broken configuration leaves the running workers untouched and reports
    success from having sent the signal, so without that check a bad deploy
    looks like a good one until something restarts Nginx -- possibly months
    later, unattended.
    """
    answer = _nginx_via_control_dir("reload", timeout=settings.NGINX_CONTROL_TIMEOUT)
    if answer is None:
        answer = _nginx_direct(["nginx", "-s", "reload"], timeout=settings.NGINX_CONTROL_TIMEOUT)

    success, output, reachable = answer
    logger.info(
        "nginx reload: %s", "ok" if success else ("failed" if reachable else "unreachable")
    )
    return NginxTestResult(success=success, output=output, reachable=reachable)


# ---------------------------------------------------------------------------
# Deploy
# ---------------------------------------------------------------------------

def config_deploy(*, user=None) -> ConfigDeployLog:
    """
    Render, verify and activate the configuration.

    Returns the log entry either way; a failed deploy is a recorded outcome,
    not an exception, because the caller is usually a Celery task whose job is
    to report rather than to crash.
    """
    configs = config_render()
    snapshot = "\n".join(f"# ===== {n} =====\n{c}" for n, c in configs.items())

    log = ConfigDeployLog.objects.create(
        status=ConfigDeployLog.Status.PENDING,
        config_snapshot=snapshot,
        deployed_by=user,
    )

    backup_path = None
    staged = None
    bundle = None
    try:
        backup_path = config_backup()
        config_write(configs)

        log.status = ConfigDeployLog.Status.TESTING
        log.save(update_fields=["status"])

        test = nginx_test()

        if not test.success and not test.reachable:
            # Nginx could not be asked, which is not the same as Nginx saying
            # no -- and the difference decides whether rolling back helps or
            # hurts. A gateway that is down is usually down *because of* the
            # configuration on disk, so restoring it puts the broken file back
            # and the deploy that would have fixed things becomes the deploy
            # that kept them broken. The freshly rendered configuration stays,
            # and loads when Nginx next starts.
            log.status = ConfigDeployLog.Status.FAILED
            log.error_output = (
                f"{test.output}\n\n"
                "The new configuration has been written and kept, because it "
                "could not be checked rather than because it failed a check. "
                "It will be loaded the next time Nginx starts. Start it and "
                "deploy again to verify:\n"
                "    docker compose up -d --force-recreate nginx"
            )[:8000]
            log.completed_at = timezone.now()
            log.save(update_fields=["status", "error_output", "completed_at"])
            logger.error("Deploy #%s could not reach Nginx; kept the new config", log.pk)
            return log

        if not test.success:
            config_restore(backup_path)
            return _fail(log, test.output)

        # Other gateway nodes, if any: stage and test on every one before
        # anything reloads anywhere. See apps/nodes/services.py for the rules.
        nodes = node_services.enabled_nodes()
        if nodes:
            bundle = build_bundle(configs)
            log.bundle_digest = bundle.digest
            log.save(update_fields=["bundle_digest"])
            staged = node_services.stage_on_nodes(deploy=log, nodes=nodes, bundle=bundle)
            if staged.refused:
                node_services.rollback_on_nodes(deploy=log, nodes=staged.ok, bundle=bundle)
                config_restore(backup_path)
                return _fail(log, "Rejected by another gateway node; nothing was "
                             "activated anywhere.\n\n" + staged.refusal_message("refused it"))

        reload_result = nginx_reload()
        if not reload_result.success:
            # Only roll back when the reload was actually refused. If Nginx
            # became unreachable between the test and the reload it is not
            # serving this configuration or any other, and the tested one is
            # the better thing to leave on disk.
            if reload_result.reachable:
                config_restore(backup_path)
                nginx_reload()
            if staged is not None:
                node_services.rollback_on_nodes(deploy=log, nodes=staged.ok, bundle=bundle)
            return _fail(log, f"Reload failed: {reload_result.output}")

        warnings = []
        if staged is not None:
            committed = node_services.commit_on_nodes(deploy=log, nodes=staged.ok, bundle=bundle)
            if committed.refused:
                # Tested everywhere, then a reload was refused somewhere. Every
                # node goes back, so no two nodes serve different configs.
                node_services.rollback_on_nodes(deploy=log, nodes=committed.ok, bundle=bundle)
                config_restore(backup_path)
                nginx_reload()
                return _fail(log, "A gateway node refused to reload; every node was "
                             "rolled back.\n\n" + committed.refusal_message("refused to reload"))
            skipped = staged.unreachable + committed.unreachable
            if skipped:
                warnings.append(
                    "Deployed, but these gateway nodes could not be reached and are "
                    "still serving their previous configuration. They are updated "
                    "automatically when they answer again:\n" + "\n".join(
                        f"  {node.name}: {output}" for node, output in skipped)
                )

        log.status = ConfigDeployLog.Status.DEPLOYED
        log.error_output = "\n\n".join(warnings)[:8000]
        log.completed_at = timezone.now()
        log.save(update_fields=["status", "error_output", "completed_at"])
        logger.info("Deploy #%s succeeded", log.pk)
        return log

    except Exception as exc:
        # Nginx is still serving the previous configuration from memory, but
        # the files on disk may be half-written. The next reload -- a renewal,
        # a cache purge, a restart -- would load them. Put the old ones back.
        logger.exception("Deploy #%s raised", log.pk)
        if backup_path is not None:
            try:
                config_restore(backup_path)
            except Exception:
                logger.exception("Deploy #%s could not restore its backup", log.pk)
        if staged is not None:
            try:
                node_services.rollback_on_nodes(deploy=log, nodes=staged.ok, bundle=bundle)
            except Exception:
                logger.exception("Deploy #%s could not roll back other nodes", log.pk)
        return _fail(log, str(exc))


def _fail(log: ConfigDeployLog, error: str) -> ConfigDeployLog:
    log.status = ConfigDeployLog.Status.FAILED
    log.error_output = error[:8000]
    log.completed_at = timezone.now()
    log.save(update_fields=["status", "error_output", "completed_at"])
    logger.error("Deploy #%s failed: %s", log.pk, error)
    return log


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------

def cache_purge_all() -> CachePurgeResult:
    """
    Empty the cache.

    Blunt: every subsequent request misses until the cache refills, so a busy
    gateway hands its whole load to the backends for a moment. Prefer
    cache_purge_url when you know what changed.
    """
    cache_dir = Path(settings.NGINX_CACHE_DIR)
    purged, errors = 0, []

    if not cache_dir.exists():
        return CachePurgeResult(purged=0, keys=[], errors=[f"{cache_dir} is not mounted here"])

    for entry in cache_dir.iterdir():
        if entry.name.startswith("."):
            continue
        try:
            if entry.is_dir():
                shutil.rmtree(entry)
            else:
                entry.unlink()
            purged += 1
        except PermissionError:
            # Nginx owns this tree, because it is the thing that writes it.
            # The control plane stopped running as root, so it can no longer
            # delete another user's files -- and it should not be given the
            # chance to, since the ownership is what keeps the cache working.
            #
            # Said plainly rather than as an errno, because the next question
            # is always "so how do I clear the cache".
            errors.append(
                f"{entry.name}: the gateway owns its cache and the control "
                "plane no longer runs as root, so it cannot delete these "
                "directly. Reloading the gateway does not clear a cache "
                "either. Until this is routed through the gateway itself, "
                "clear it from the host: "
                "docker compose exec nginx sh -c 'rm -rf /var/cache/nginx/*' "
                "&& make reload"
            )
            break
        except OSError as exc:
            errors.append(str(exc))

    logger.info("Purged %d cache shards", purged)
    return CachePurgeResult(purged=purged, keys=[], errors=errors)


def cache_purge_url(
    *,
    host: str,
    uri: str,
    scheme: str = "https",
    method: str = "GET",
    key_suffixes: list[str] | None = None,
) -> CachePurgeResult:
    """
    Remove one URL from the cache.

    Nginx's own purge directive is a commercial feature, but the on-disk layout
    is derivable: the entry lives at a path built from the MD5 of its cache
    key. A route that keys on extra headers has one entry per variant, so the
    caller passes the variant suffixes to clear them all.
    """
    if not uri.startswith("/"):
        uri = "/" + uri

    suffixes = key_suffixes if key_suffixes else [""]
    purged, cleared_keys, errors = 0, [], []

    for suffix in suffixes:
        key = cache_key_for(scheme=scheme, host=host, uri=uri, method=method, suffix=suffix)
        path = cache_path_for_key(key=key)
        try:
            path.unlink()
            purged += 1
            cleared_keys.append(key)
        except FileNotFoundError:
            continue
        except OSError as exc:
            errors.append(f"{key}: {exc}")

    logger.info("Purged %d entries for %s%s", purged, host, uri)
    return CachePurgeResult(purged=purged, keys=cleared_keys, errors=errors)


def cache_variant_suffixes(*, rule: RoutingRule) -> list[str]:
    """
    Every cache-key tail a route can produce.

    Only the normalised Accept-Encoding map has a known, finite set of values.
    Arbitrary keyed headers cannot be enumerated, so those routes are purged
    by their unkeyed variant and the rest expire on their own.
    """
    headers = [h.lower() for h in (rule.cache_key_headers or [])]
    if headers == ["accept-encoding"]:
        return ["", "gzip", "br", "zstd"]
    if not headers:
        return [""]
    return [""]
