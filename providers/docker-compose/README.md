# Sandbox pool: Docker Compose

Runs agent sandboxes on your own Linux host with Docker Compose. The orchestrator enrolls with the platform, keeps an
outbound tunnel and starts sandbox containers on request; the egress proxy is the only way out for sandboxes and swaps
secret placeholders for real values on the way out.

Full documentation is in the repository's [docs](../../docs): [getting started](../../docs/getting-started.md),
[configuration](../../docs/configuration.md), [security](../../docs/security.md),
[troubleshooting](../../docs/troubleshooting.md), [protocol](../../docs/protocol.md).

## Services

| Service | Role | Networks |
|---|---|---|
| `socket-proxy` | Filters the Docker API (containers, exec, volumes, networks, read-only images) | `docker` |
| `identity-init` | One-shot: lays out the identity volume | none |
| `egress` | Sandbox proxy, secret swap, local CA, relay to the platform | `sandbox`, `control`, `outside` |
| `orchestrator` | Enrolls, holds the tunnel, drives Docker | `docker`, `control`, `sandbox` |
| `browser-image` | Carries the browser image so `docker compose pull` fetches it; never runs anything | none |
| sandboxes | Created on demand: `sbx-ws-<key>` (workspace), `sbx-br-<key>` (browser), `sbx-mcp-<key>` (MCP server) | `sandbox` only |

`sandbox`, `control` and `docker` are internal networks without a route out; only `egress` joins `outside`.

## Requirements

A **dedicated** Linux host, Docker Engine 25+, Docker Compose plugin v2.24+, outbound HTTPS to the platform
(`https://platform.botpods.app`), no inbound ports. Optional: gVisor (`runsc`).

## Install (from a checkout)

1. In the platform UI: Environments, Sandbox pools, create a pool, copy the token (valid one hour, single use).
2. Then:

```sh
cp .env.example .env              # set POOL_TOKEN=sbpr_...
docker compose -f compose.yaml -f compose.build.yaml up -d --build
docker compose logs -f orchestrator
```

3. Wait for the pool to show **Online**, then remove `POOL_TOKEN` from `.env`.
4. Assign the pool to an agent in the platform UI.

No prebuilt images are published. To install on machines without a checkout, build once and push to your own registry:

```sh
scripts/build-images.sh --tag 0.1.0 --push registry.example.com/acme
```

Put the printed `POOL_IMAGE=` and `POOL_BROWSER_IMAGE=` lines in `.env` on the target machine, copy `compose.yaml` and
`.env.example` there, and run `docker compose pull && docker compose up -d --no-build`.

## Configuration

Set in `.env`; defaults in parentheses. Full reference: [configuration](../../docs/configuration.md).

| Variable | Meaning |
|---|---|
| `POOL_TOKEN` | Registration token, first boot only |
| `PLATFORM_URL` (`https://platform.botpods.app`) | Platform base URL |
| `POOL_MAX_SANDBOXES` (`10`) | Running sandboxes; beyond it requests fail with `pool_capacity` |
| `POOL_INSTANCE_TYPES` (built-in six sizes) | JSON array of the sandbox sizes this pool offers; reported to the platform |
| `POOL_DEFAULT_INSTANCE` (`basic`) / `POOL_DEFAULT_BROWSER_INSTANCE` (`standard-1`) | Size used when none is named; must be in the list |
| `POOL_MCP` (`on`) / `POOL_DEFAULT_MCP_INSTANCE` (`POOL_DEFAULT_INSTANCE`) | `off`, `0` or `false` stops the pool advertising the `mcp` capability; size used for MCP sandboxes when none is named |
| `POOL_TMPFS_MB` (`256`) | `/tmp` size per sandbox |
| `POOL_RUNTIME` | `runsc` for gVisor |
| `POOL_IMAGE`, `POOL_BROWSER_IMAGE` | Image references (empty browser image disables the browser capability) |
| `POOL_BROWSER_SECCOMP` | Seccomp profile for browser sandboxes, or `unconfined` |

## Operations

- **Logs:** `docker compose logs -f orchestrator egress`.
- **Sandboxes:** `docker ps -a --filter label=sandbox-pool.pool`.
- **Upgrade:** `git pull && docker compose -f compose.yaml -f compose.build.yaml up -d --build` (or pull new tags and `up -d --no-build`). Identity and volumes are kept; running sandboxes are not touched.
- **Re-enroll:** `docker compose down`, `docker volume rm sandbox-pool_pool-identity`, set the new token, `docker compose up -d`, `docker compose restart egress`.
- **Backup:** `ws-<key>` and `br-<key>` volumes, plus `sandbox-pool_pool-identity` to avoid re-enrolling. See [getting started](../../docs/getting-started.md#backup).
- **Remove and erase data:** see [getting started](../../docs/getting-started.md#remove-and-revoke).

## Isolation at a glance

Sandboxes have all capabilities dropped, `no-new-privileges`, a read-only root filesystem, CPU/memory/PID limits and an
internal network with no route out. Workspaces mount `ws-<key>` at `/workspace`. Browser sandboxes run Chromium's own
sandbox and use `seccomp-browser.json`, the one relaxation: Docker's default profile plus `clone`, `setns`, `unshare` and `chroot` without a capability condition, because Chromium's namespace sandbox calls `chroot` inside its own user namespace (the kernel still requires `CAP_SYS_CHROOT`, which it holds only there; the container itself keeps no capabilities). The orchestrator is root-equivalent through the Docker
socket, hence the dedicated host. MCP sandboxes run one stdio MCP server each from the pool image, with no volume: the
launcher (`ROLE=mcp`) is the container's main process and keeps only `SETUID`, `SETGID` and `KILL` to start the server
as `1000:1000`; the connector keeps the per-container bearer token in memory, so after an orchestrator restart those
containers are removed and the platform starts them again. Details: [security](../../docs/security.md).

## Files

| File | Purpose |
|---|---|
| `compose.yaml` | The services, networks and volumes (no build section) |
| `compose.build.yaml` | Build-from-checkout override |
| `.env.example` | Template for `.env` |
| `Dockerfile` | One image, `ROLE` selects orchestrator, egress, workspace, mcp or browser (`--target browser`) |
| `entrypoint.sh` | Role entrypoint; builds the CA bundle in workspace sandboxes and starts the launcher in MCP sandboxes |
| `seccomp-browser.json` | Seccomp profile for browser sandboxes |
| `scripts/build-images.sh` | Builds (and optionally pushes) both images |

## Tests

`npm test` from the repository root runs unit and fake-platform/fake-Docker suites. The real Docker integration test is
`POOL_IT_DOCKER=1 npx tsx --test providers/docker-compose/test/integration.test.ts` (needs a Docker host).
