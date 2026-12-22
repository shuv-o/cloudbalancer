/**
 * Gateway nodes: the other machines that serve the same sites as this one.
 *
 * This machine renders the configuration; every node here receives it, with
 * the certificates it names, on each deploy. A node that refuses a deploy
 * stops it everywhere. A node that is unreachable is skipped and caught up
 * when it answers again — so the question this page answers first is "would
 * a failover right now serve the same thing?", which is what "in sync" means.
 */
import { useState } from "react";
import { ApiError, api } from "../lib/api";
import { useAction, useResource } from "../lib/hooks";
import { relativeTime } from "../lib/format";
import { Empty, Field, Modal, Notice, Panel, Row, Tag, useToast } from "../components/ui";

interface GatewayNode {
  id: number;
  name: string;
  address: string;
  port: number;
  tls_fingerprint: string;
  is_enabled: boolean;
  last_seen_at: string | null;
  last_error: string;
  active_digest: string;
  agent_version: string;
  in_sync: boolean | null;
}

type Condition = "disabled" | "unreachable" | "never" | "behind" | "synced";

function conditionOf(node: GatewayNode): Condition {
  if (!node.is_enabled) return "disabled";
  if (node.last_error) return "unreachable";
  if (!node.last_seen_at) return "never";
  if (node.in_sync === false) return "behind";
  return "synced";
}

const LABEL: Record<Condition, [string, "hit" | "warn" | "down" | "neutral"]> = {
  synced: ["in sync", "hit"],
  behind: ["behind", "warn"],
  never: ["not contacted yet", "warn"],
  unreachable: ["unreachable", "down"],
  disabled: ["disabled", "neutral"],
};

const ROW_STATE = {
  synced: "healthy",
  behind: "degraded",
  never: "degraded",
  unreachable: "down",
  disabled: "idle",
} as const;

const EMPTY_FORM = { name: "", address: "", port: "8443", tls_fingerprint: "" };

export function Nodes() {
  const { data, reload } = useResource<{ expected_digest: string; nodes: GatewayNode[] }>(
    "/api/v1/nodes/",
    10000,
  );
  const toast = useToast();
  const [registering, setRegistering] = useState(false);
  const [form, setForm] = useState(EMPTY_FORM);
  const [shownSecret, setShownSecret] = useState<{ name: string; secret: string } | null>(null);

  const [register, { busy, error }] = useAction(async () => {
    const created = await api.post<GatewayNode & { secret: string }>("/api/v1/nodes/", {
      ...form,
      port: Number(form.port) || 8443,
    });
    setRegistering(false);
    setForm(EMPTY_FORM);
    setShownSecret({ name: created.name, secret: created.secret });
    reload();
  });

  const [check] = useAction(async (node: GatewayNode) => {
    try {
      const answer = await api.post<GatewayNode & { reachable: boolean; output: string }>(
        `/api/v1/nodes/${node.id}/check/`,
      );
      toast(
        answer.reachable ? `${node.name} answered.` : `${node.name}: ${answer.output}`,
        answer.reachable ? undefined : "error",
      );
    } finally {
      reload();
    }
  });

  const [toggle] = useAction(async (node: GatewayNode) => {
    await api.patch(`/api/v1/nodes/${node.id}/`, { is_enabled: !node.is_enabled });
    reload();
  });

  const [rotate] = useAction(async (node: GatewayNode) => {
    const sure = window.confirm(
      `Make a new secret for ${node.name}? Deploys to it fail until the new secret is in its .env and the agent is restarted.`,
    );
    if (!sure) return;
    const answer = await api.post<{ secret: string }>(`/api/v1/nodes/${node.id}/rotate-secret/`);
    setShownSecret({ name: node.name, secret: answer.secret });
  });

  const [remove] = useAction(async (node: GatewayNode) => {
    const sure = window.confirm(
      `Remove ${node.name}? It stops receiving deploys and keeps serving whatever it has now. If it can still take the public IP, stop keepalived on it first.`,
    );
    if (!sure) return;
    await api.delete(`/api/v1/nodes/${node.id}/`);
    toast(`${node.name} removed.`);
    reload();
  });

  if (!data) return <div style={{ color: "var(--text-faint)" }}>Loading…</div>;

  const fieldError = (name: string) => (error as ApiError | null)?.fields?.[name]?.[0];
  const enabled = data.nodes.filter((n) => n.is_enabled);
  const lagging = enabled.filter((n) => conditionOf(n) !== "synced");

  return (
    <>
      <header className="page-head">
        <div>
          <h1>Gateway nodes</h1>
          <p>
            Other machines serving the same sites. Every deploy is tested on
            all of them before any reloads; one refusal stops it everywhere.
          </p>
        </div>
        <div className="page-actions">
          <button className="btn btn--primary" onClick={() => setRegistering(true)}>
            Register a node
          </button>
        </div>
      </header>

      {lagging.length > 0 && (
        <Notice tone="warn">
          {lagging.map((n) => n.name).join(", ")}{" "}
          {lagging.length === 1 ? "is" : "are"} not serving the latest deploy.
          A failover to {lagging.length === 1 ? "it" : "them"} now would serve
          an older configuration. Nodes are caught up automatically when they
          answer.
        </Notice>
      )}

      <Panel title="Nodes" hint="This machine (the panel) is not listed; it always deploys locally" flush>
        {data.nodes.length === 0 ? (
          <Empty
            title="Only this machine"
            body="Deploys go to this gateway alone, as they always have. To add a standby, run deploy/node/provision-node.sh on it and register the address and fingerprint it prints."
          />
        ) : (
          <div className="rows">
            {data.nodes.map((node) => {
              const condition = conditionOf(node);
              const [label, tone] = LABEL[condition];
              return (
                <Row key={node.id} state={ROW_STATE[condition]} columns="minmax(0,1fr) auto auto">
                  <div>
                    <div className="row__primary">
                      {node.name}{" "}
                      <span className="mono" style={{ color: "var(--text-dim)" }}>
                        {node.address}:{node.port}
                      </span>
                    </div>
                    <div className="row__secondary">
                      {node.last_seen_at
                        ? `seen ${relativeTime(node.last_seen_at)}`
                        : "never answered"}
                      {node.agent_version && ` · agent v${node.agent_version}`}
                      {" · pin "}
                      <span className="mono">{node.tls_fingerprint.slice(0, 16)}…</span>
                    </div>
                    {node.last_error && (
                      <div className="row__secondary" style={{ color: "var(--down)" }}>
                        {node.last_error}
                      </div>
                    )}
                  </div>
                  <Tag tone={tone}>{label}</Tag>
                  <div style={{ display: "flex", gap: 6 }}>
                    <button className="btn btn--small" onClick={() => check(node)}>
                      Check
                    </button>
                    <button className="btn btn--small btn--ghost" onClick={() => toggle(node)}>
                      {node.is_enabled ? "Disable" : "Enable"}
                    </button>
                    <button className="btn btn--small btn--ghost" onClick={() => rotate(node)}>
                      New secret
                    </button>
                    <button className="btn btn--small btn--ghost" onClick={() => remove(node)}>
                      Remove
                    </button>
                  </div>
                </Row>
              );
            })}
          </div>
        )}
      </Panel>

      {registering && (
        <Modal
          title="Register a node"
          subtitle="The values deploy/node/provision-node.sh printed on the node"
          onClose={() => setRegistering(false)}
          footer={
            <>
              <button className="btn btn--ghost" onClick={() => setRegistering(false)}>
                Cancel
              </button>
              <button className="btn btn--primary" onClick={() => register()} disabled={busy}>
                {busy ? "Registering…" : "Register"}
              </button>
            </>
          }
        >
          {error && !Object.keys(error.fields ?? {}).length && (
            <Notice tone="error">{error.message}</Notice>
          )}
          <Field label="Name" help="e.g. gateway-b" error={fieldError("name")}>
            <input
              className="input"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
            />
          </Field>
          <Field
            label="Private address"
            help="The agent receives private keys; a public address is refused."
            error={fieldError("address")}
          >
            <input
              className="input mono"
              value={form.address}
              placeholder="10.10.0.12"
              onChange={(e) => setForm({ ...form, address: e.target.value })}
            />
          </Field>
          <Field label="Agent port" error={fieldError("port")}>
            <input
              className="input mono"
              value={form.port}
              onChange={(e) => setForm({ ...form, port: e.target.value })}
            />
          </Field>
          <Field
            label="Certificate fingerprint (SHA-256)"
            help="Pinned: the panel talks only to the agent holding this certificate."
            error={fieldError("tls_fingerprint")}
          >
            <input
              className="input mono"
              value={form.tls_fingerprint}
              onChange={(e) => setForm({ ...form, tls_fingerprint: e.target.value })}
            />
          </Field>
        </Modal>
      )}

      {shownSecret && (
        <Modal
          title={`Secret for ${shownSecret.name}`}
          subtitle="Shown once. It is stored encrypted and cannot be displayed again."
          onClose={() => setShownSecret(null)}
          footer={
            <button className="btn btn--primary" onClick={() => setShownSecret(null)}>
              I have copied it
            </button>
          }
        >
          <p style={{ marginTop: 0 }}>
            On the node, put this in <span className="mono">deploy/node/.env</span>:
          </p>
          <pre className="mono" style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>
            AGENT_SECRET={shownSecret.secret}
          </pre>
          <p>
            then run{" "}
            <span className="mono">docker compose --env-file .env up -d --build</span> in{" "}
            <span className="mono">deploy/node</span>, and press Check here.
          </p>
        </Modal>
      )}
    </>
  );
}
