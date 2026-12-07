# Configuration

The Docker Compose provider is configured through environment variables in `providers/docker-compose/.env` (read by
`compose.yaml`). Defaults below are those of the orchestrator and `compose.yaml`. Values outside the stated range make
the orchestrator refuse to start.

## Variables you set in `.env`

| Variable | Default | Meaning |
|---|---|---|
| `POOL_TOKEN` | empty | One-time registration token (`sbpr_...`). Needed on **first boot only**; remove it after the pool enrolled. Without it and without a stored identity the orchestrator exits with `POOL_TOKEN is required on first boot`. |
| `PLATFORM_URL` | `https://platform.botpods.app` | Base URL of the platform. Used by the orchestrator and the egress. |
| `POOL_IMAGE` | `sandbox-pool:local` | Image used for the orchestrator, the egress and workspace sandboxes. Point it at your own registry for multi-host installs. |
| `POOL_BROWSER_IMAGE` | `sandbox-pool-browser:local` | Image browser sandboxes start from. If empty, the pool does not advertise the `browser` capability. |
| `POOL_BROWSER_SECCOMP` | `/opt/pool/seccomp-browser.json` | Seccomp profile for browser sandboxes (a path inside the pool image), or `unconfined`. The default is Docker's default profile plus the user-namespace syscalls Chromium's sandbox needs. Prefer it over `unconfined`. |
| `POOL_MAX_SANDBOXES` | `10` | Maximum number of **running** sandboxes (workspace, browser and mcp together). Range 1 to 1000. Requests beyond it fail with `pool_capacity`. Raise it only as far as your host's CPU, memory and disk allow. |
| `POOL_INSTANCE_TYPES` | built-in list | JSON array of the sandbox sizes this pool offers; see [Instance types](#instance-types). |
| `POOL_DEFAULT_INSTANCE` | `basic` | Size used for workspace sandboxes when the platform names none. Must be in the list. |
| `POOL_DEFAULT_BROWSER_INSTANCE` | `standard-1` | Size used for browser sandboxes when the platform names none. Must be in the list. |
| `POOL_MCP` | `on` | Whether the pool advertises the `mcp` capability: disposable sandboxes that each run one stdio MCP server from the pool image (see [security.md](security.md)). `off`, `0` or `false` disable it; the platform then sends no mcp operations to this pool, and an mcp request that arrives anyway fails with `invalid_args`. |
| `POOL_DEFAULT_MCP_INSTANCE` | `POOL_DEFAULT_INSTANCE` | Size used for mcp sandboxes when the platform names none. Must be in the list. |
| `POOL_TMPFS_MB` | `256` | Size of `/tmp` and `/var/tmp` in each sandbox. It counts against the sandbox's memory. Range 16 to 8192. mcp sandboxes also get a memory-backed `/workspace` of this size. |
| `POOL_RUNTIME` | empty | Container runtime for sandboxes. Set `runsc` to run them under gVisor. If Docker does not know the runtime, starting a sandbox fails with `internal`. |
| `WARM_POOL` | `0` | **Not implemented.** A non-zero value only logs a warning. |
| `LOG_LEVEL` | `info` | Log verbosity of the orchestrator. Logs are JSON lines and never contain secrets. |

## Instance types

You decide which sandbox sizes this pool offers. Set `POOL_INSTANCE_TYPES` to a JSON array on one line (single-quote
it in `.env`):

```
POOL_INSTANCE_TYPES='[{"name":"small","cpus":0.5,"memoryMb":1024,"pids":512},{"name":"large","cpus":4,"memoryMb":8192}]'
```

| Field | Rule |
|---|---|
| `name` | Required. Lowercase letters, digits, `.`, `_`, `-`; starts with a letter or digit; at most 64 characters. Unique in the list. |
| `cpus` | Required. Number from 0.01 to 256. Fractions are allowed. |
| `memoryMb` | Required. Integer MiB from 64 to 1048576. No swap. |
| `pids` | Optional. Integer from 16 to 1048576. Default 1024. |

The list holds 1 to 32 entries. The orchestrator validates it at startup and refuses to start, with a message naming the
problem, if it is invalid. `POOL_DEFAULT_INSTANCE`, `POOL_DEFAULT_BROWSER_INSTANCE` and `POOL_DEFAULT_MCP_INSTANCE` must
each name an entry of the list, otherwise startup fails too.

When `POOL_INSTANCE_TYPES` is unset, the pool offers these sizes (the same ones the BotPods hosted pool offers):

| Name | CPUs | Memory | PIDs |
|---|---|---|---|
| `lite` | 0.0625 | 256 MiB | 256 |
| `basic` | 0.25 | 1 GiB | 512 |
| `standard-1` | 0.5 | 4 GiB | 1024 |
| `standard-2` | 1 | 6 GiB | 2048 |
| `standard-3` | 2 | 8 GiB | 2048 |
| `standard-4` | 4 | 12 GiB | 4096 |

If you set your own list and keep the default names, `basic` and `standard-1` must still be in it, or you must change
`POOL_DEFAULT_INSTANCE` / `POOL_DEFAULT_BROWSER_INSTANCE` to names you defined.

### How the platform uses the list

The pool reports the list to the platform every time it connects. The platform picks the size per sandbox from the
**Environment preset** the agent uses: an Environment is attached to this pool and names one of its sizes (and
optionally a browser size). The platform only offers, and only accepts, sizes this pool reported, so a new or changed
list appears after the pool reconnects (restart the orchestrator after editing `.env`). A pool that never connected
has not reported a list yet, and Environments cannot be attached to it until it does.

If a request names a size the pool does not have (for example you removed it after an Environment was saved), the
sandbox fails with `invalid_args` and `unknown instance type: <name>`; the pool never silently falls back to another
size. When a request names no size, the defaults above apply.

### Capacity planning

`POOL_MAX_SANDBOXES` limits how many sandboxes run at once, whatever their size. The pool enforces per-sandbox limits
but does not check that they fit your host. Size the host for the worst case: `POOL_MAX_SANDBOXES` times the largest
memory size you expect to be used (for example 10 sandboxes of a 12 GiB size need 120 GiB), plus `POOL_TMPFS_MB` per
sandbox, which counts against its memory. Either keep the largest sizes small or lower `POOL_MAX_SANDBOXES`.

## Variables set by `compose.yaml` (normally leave alone)

These wire the services together. Change them only if you modify the Compose file.

| Variable | Default in Compose | Meaning |
|---|---|---|
| `DOCKER_HOST` | `tcp://socket-proxy:2375` | Docker API endpoint (the filtering proxy). |
| `SANDBOX_NETWORK` | `sandbox-pool-sandbox` | Internal network sandboxes join. |
| `CA_VOLUME` | `sandbox-pool-ca` | Volume with the public CA certificate, mounted read-only into sandboxes. |
| `PLATFORM_PROXY` | `http://egress-control:3129` | CONNECT proxy the orchestrator uses to reach the platform. Empty means connect directly. |
| `EGRESS_REGISTRY_URL` | `http://egress-control:9101` | Where the orchestrator registers sandbox IPs with the egress. |
| `SANDBOX_PROXY_URL` | `http://egress-sandbox:3128` | Proxy URL as seen from inside a sandbox. |
| `IDENTITY_DIR` | `/identity` | Where the orchestrator keeps its identity. |
| `EGRESS_IDENTITY_DIR` | `/identity-egress` | Where the egress reads its keys (read-only). |
| `EGRESS_CA_DIR` | `/egress-ca` | Where the egress keeps the CA key and certificate. |
| `POOL_CA_DIR` | `/pool-ca` | Where the egress publishes the public CA certificate. |
| `EGRESS_PROXY_PORT` | `3128` | Sandbox-facing proxy port. |
| `EGRESS_REGISTRY_PORT` | `9101` | Registry API port (control network only). |
| `EGRESS_PLATFORM_PROXY_PORT` | `3129` | Platform CONNECT proxy port (control network only). |
| `EGRESS_SANDBOX_BIND` / `EGRESS_CONTROL_BIND` | set by the entrypoint | Interface addresses the egress listens on. |
| `EGRESS_SANDBOX_ALIAS` / `EGRESS_CONTROL_ALIAS` | `egress-sandbox` / `egress-control` | Network aliases of the egress. |

## Volumes and networks

| Name | Purpose |
|---|---|
| `sandbox-pool_pool-identity` | Pool identity and keys. The egress mounts only its own subdirectory, read-only. |
| `sandbox-pool_egress-ca` | Local CA private key and certificate. Never mounted into sandboxes. |
| `sandbox-pool-ca` | Only `ca.crt`, mounted read-only into sandboxes. |
| `ws-<key>` | One workspace (mounted at `/workspace`). |
| `br-<key>` | One browser profile (mounted at `/profile`). |
| `sandbox-pool-sandbox`, `-control`, `-docker` (internal), `-outside` | See [security.md](security.md). |

Sandbox containers are named `sbx-ws-<key>`, `sbx-br-<key>` and `sbx-mcp-<key>` and labelled `sandbox-pool.*`. An mcp
sandbox has no volume.

## Idle behavior

The platform chooses when a sandbox is considered idle (`inactivityMs`) and its persistence. After the idle period a
sandbox with persistence `pool-volume` is stopped and its volume is kept; a sandbox with persistence `none` is destroyed
with its volume. Running processes and port traffic count as activity. An mcp sandbox is always destroyed when idle; a
request, or a response stream that is still open, counts as activity.
