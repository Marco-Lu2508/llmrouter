# LLM Router (Helm)

Self-hosted, OpenAI-compatible LLM gateway. One container image, SQLite by default.

## Modes — every pod has its OWN database file

The chart **always** renders a StatefulSet. Every pod gets its own PVC via
`volumeClaimTemplates` and its own `/data/llmrouter.db`. A PVC is never shared
between pods (sharing one SQLite file would corrupt data).

| Mode | Workload | Data |
| --- | --- | --- |
| `replicaCount: 1` (default) | StatefulSet, 1 pod | SQLite on its own PVC |
| `replicaCount > 1` | StatefulSet, N pods | Each pod: own PVC + own SQLite file. **Requires PostgreSQL** (`postgres.url` or `postgres.existingSecret`); rendering fails without it. |

### What the PostgreSQL cluster bus syncs — and what it does not

Identifier: each pod uses its `HOSTNAME` (the StatefulSet pod name, e.g.
`llmrouter-0`) as node id (`src/ext/v3/mod.rs` → `pg_cluster::start`).

Synced via PostgreSQL (`src/ext/v3/pg_cluster.rs`): node heartbeats,
cache invalidations (`settings_changed`, `cache_clear`, `provider_changed`),
security events (session revocations, one-time tokens, MCP sessions),
route-down signals, and rate-limit / loop-breaker counters (every 2 s).

**Not synced:** the SQLite databases themselves. Providers, models, routes,
users, keys, usage and settings written on one pod stay on that pod's PVC.
With several replicas, writes must be routed consistently (or each pod must
be provisioned identically, e.g. via the declarative config file below) —
the cluster bus only keeps caches, sessions and counters coherent.
Declarative config (`LR_CONFIG_FILE`) runs on every pod at startup and is
therefore the safe way to provision a multi-replica install identically.

## Quick start

```sh
# Keep this key: all stored provider keys are encrypted with it.
kubectl create secret generic llmrouter-key --from-literal=LR_SECRET_KEY="$(openssl rand -hex 32)"
helm install llmrouter deploy/helm/llmrouter --set secret.existingSecret=llmrouter-key
kubectl port-forward svc/llmrouter 8000:8000
curl localhost:8000/health
```

Without your own `LR_SECRET_KEY` rendering **fails** unless you set
`secret.generate: true`. With `generate: true` the chart creates a key and keeps it
across upgrades (`lookup` + `helm.sh/resource-policy: keep`). Important: tools that
render offline (`helm template` under Argo CD / Flux) have no cluster access, so
`lookup` returns nothing there — with silent generation every sync would render a
**new** key and make all encrypted data unreadable. That is why generation must be
opt-in and a missing key aborts rendering instead.

## Secrets

- `secret.values.LR_SECRET_KEY` sets the master key explicitly (recommended).
  `secret.generate: true` generates and retains one (see above).
  `LR_SECRET_KEY_PREVIOUS` (comma-separated old keys) and `LR_PROXY_SECRET`
  are mounted from the same Secret and reach the pod
  (`LR_SECRET_KEY_PREVIOUS_FILE`, `LR_PROXY_SECRET`).
- `secret.existingSecret` references a Secret you manage yourself. It must
  contain `LR_SECRET_KEY`; `LR_SECRET_KEY_PREVIOUS` / `LR_PROXY_SECRET` are
  optional keys in the same Secret (read via the mounted files / env in the
  pod template).
- `postgres.url` creates a `-postgres` Secret; alternatively reference an
  existing one with `postgres.existingSecret` + `postgres.secretKey`.

## Persistence

- Default: per-pod PVCs from `volumeClaimTemplates` (`persistence.*`).
- `persistence.enabled=false`: `emptyDir` per pod (data lost on restart).
- `persistence.existingClaim`: **single-pod only** — with `replicaCount > 1`
  sharing one claim is refused at render time (`fail`), because two pods
  would corrupt one SQLite file. Use per-pod claims instead.

## Ingress / Gateway API

- `ingress.enabled=true` renders a `networking.k8s.io/v1` Ingress.
- `httpRoute.enabled=true` renders a Gateway API `HTTPRoute` instead.
  The chart does not create a Gateway; reference an existing one via `httpRoute.parentRefs`.

## Declarative config (`LR_CONFIG_FILE`)

Set `configFile.enabled=true` and provide `configFile.content` (YAML) or
`configFile.existingConfigMap`. The file is mounted at
`/etc/llmrouter-config/config.yaml` and applied at startup in one transaction.
Secrets inside the file must be `${ENV}` or `file:<path>` references — plaintext
secrets are rejected and the pod fails to start. Schema: `config.schema.json`.
Commands: `llmrouter config validate|diff|export`.

## Probes, security, monitoring

- Liveness/readiness probe `/health` (parameters under `probes.*`).
- Non-root user `10001`, read-only root filesystem (`/data` stays writable via PVC/emptyDir),
  dropped capabilities, RuntimeDefault seccomp.
- `serviceMonitor.enabled=true` renders a Prometheus `ServiceMonitor` for `/metrics`
  (requires the Prometheus Operator CRDs in the cluster).
- `networkPolicy.enabled=true` renders a default-deny-except-own-pods NetworkPolicy;
  trim `networkPolicy.ingress`/`egress` to your environment.
  DNS (port 53) stays open while `networkPolicy.allowDns` is `true`, which is the default.

## Extra environment variables

`env` is a list of entries, each with `name` plus either `value` or `valueFrom`
(`secretKeyRef`, `configMapKeyRef`, `fieldRef`, …):

```yaml
env:
  - name: FOO
    value: bar
  - name: BAR
    valueFrom:
      secretKeyRef: {name: mein-secret, key: bar}
```

## Values reference

See `values.yaml` (inline comments) and `values.schema.json` (validation).
