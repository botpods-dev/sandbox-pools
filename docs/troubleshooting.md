# Troubleshooting

Start with:

```sh
docker compose ps
docker compose logs -f orchestrator egress
docker ps -a --filter label=sandbox-pool.pool     # sandboxes
```

Logs are JSON lines and never contain secrets.

## Startup and enrollment

| Symptom | Cause and fix |
|---|---|
| `POOL_TOKEN is required on first boot` | No identity in the volume and no token. Set `POOL_TOKEN` in `.env`. |
| `POOL_INSTANCE_TYPES invalid: ...` or `POOL_DEFAULT_INSTANCE is "..."` | The instance list or a default instance name in `.env` is invalid; the message names the problem. | Fix the JSON or the name ([configuration.md](configuration.md#instance-types)) and run `docker compose up -d`. |
| `enrollment failed: HTTP 401` | The token is spent, expired (one hour) or wrong. Create a new token for the pool (Environments, Sandbox pools, Re-enroll), put it in `.env`, run `docker compose up -d`. The container waits 60 seconds before exiting so it does not hot-loop. |
| `enrollment failed: HTTP 403` | The pool was revoked. Create a new pool. |
| `docker compose` rejects the file (`volume.subpath`) | Compose plugin older than v2.24. Upgrade it. |
| Pool stays offline; log `connect failed` or `challenge failed` | No outbound HTTPS to `PLATFORM_URL`, wrong URL, or the egress is unhealthy (`docker compose ps`; the orchestrator reaches the platform through the egress CONNECT proxy). Check firewall and proxy rules on the host. |
| Log `pool was revoked or the protocol is incompatible` | Revoked in the platform, re-enrolled elsewhere (close 4403), or protocol mismatch (4400). Re-enroll or upgrade; the connector does not reconnect on its own, so restart it after fixing. |
| Flapping, close code 4409 in logs | Two orchestrators share one identity. Run exactly one per pool. |
| `identity volume is inconsistent` | The identity volume was partly copied or damaged. Re-enroll with a new token (see [getting-started.md](getting-started.md#re-enroll)). |
| Swaps fail after re-enrolling | The egress still holds the old keys. `docker compose restart egress`. |

## Errors surfaced to the platform

These are the codes the platform shows for a failed sandbox call. Most can be traced in the orchestrator log.

| Code | Meaning for you | What to do |
|---|---|---|
| `pool_offline` | No tunnel is connected, or it dropped during the call. Happens briefly during upgrades and restarts. | Check the orchestrator and network (see above). Erasure requests (`volume.delete`) may arrive after the pool reconnects. |
| `pool_revoked` | The pool was revoked, deleted or does not have the needed capability (for example no browser image). | Create a new pool, or for a missing capability set `POOL_BROWSER_IMAGE` and restart. |
| `pool_capacity` | `POOL_MAX_SANDBOXES` running sandboxes are reached. | Raise `POOL_MAX_SANDBOXES` if the host has room, or wait for idle sandboxes to stop. |
| `protocol_mismatch` | The pool and the platform do not speak the same protocol version. | Upgrade the pool to the latest version, then restart ([getting-started.md](getting-started.md#upgrade)). |
| `command_timeout` | A call exceeded its deadline (default 60 s, maximum 15 min). | Usually a slow command or a starved host; check CPU and memory. |
| `cancelled` | The platform cancelled the call. | None. |
| `sandbox_not_found` | The pool no longer has that sandbox or process (orchestrator restart, idle stop, container removed). | None needed; the platform starts a fresh one. If it keeps happening, check that nothing else removes `sbx-*` containers. |
| `stale_epoch` | A command came from an execution that has been superseded by a newer one. | None; the older execution is expected to stop. |
| `volume_missing` | Reserved for providers that can detect a vanished persistent volume. The Docker provider recreates an empty volume instead and reports a fresh workspace. | If a workspace unexpectedly resets, check whether `ws-<key>` volumes were removed or restored. |
| `restore_failed` | A browser sandbox could not start on its existing profile volume. The volume is kept. | Check browser sandbox logs (`docker logs sbx-br-<key>`) and the seccomp/user namespace requirements below. |
| `invalid_args` | Bad arguments, for example a file that is missing or over the size cap. | Not an operator problem unless it repeats for valid requests. |
| `invalid_args`: `unknown instance type: <name>` | The platform asked for a size this pool does not have, usually because an Environment names a size you removed from `POOL_INSTANCE_TYPES`. | Add the size back, or change the Environment to one of the sizes the pool reports, then restart the orchestrator so the platform sees the current list ([configuration.md](configuration.md#instance-types)). |
| `frame_too_large` | A message exceeded the 1 MiB frame limit. | None. |
| `internal` | Unexpected provider error. The message names the cause. | See below. |

### Common `internal` causes

| Message | Fix |
|---|---|
| A runtime name is reported unknown | `POOL_RUNTIME` is not registered with Docker. Install gVisor and run `runsc install`, or unset `POOL_RUNTIME`. |
| `sandbox did not become ready` | Image missing or sandbox cannot start. Check `docker logs sbx-ws-<key>`, that `POOL_IMAGE` exists on the host, and available memory and disk. |
| `browser service did not become ready` / `browser service unreachable` | Chromium failed to launch. See "Browser tools fail". |
| `port <n> unreachable` | Nothing listens on that port inside the sandbox. Usually the agent's own server is not running. |

## Browser tools fail to launch Chromium

Chromium's own sandbox needs unprivileged user namespaces.

- Use the default `POOL_BROWSER_SECCOMP` profile (Docker's default plus the namespace syscalls).
- The host kernel must allow unprivileged user namespaces. On Ubuntu 24.04 and later also set
  `sysctl kernel.apparmor_restrict_unprivileged_userns=0` or install an AppArmor profile that permits them.
- With gVisor (`POOL_RUNTIME=runsc`) make sure your runsc version supports the Chromium sandbox.

The browser never falls back to running without its sandbox.

## Secrets and network

| Symptom | Cause and fix |
|---|---|
| A request from a sandbox gets `502` | The swap failed closed: the run ended, the host is not allowed for that secret, or the platform could not be reached. Check `docker compose logs egress`. |
| A request gets `403` mentioning a secret policy | A placeholder-shaped token was sent where it is not allowed (a browser sandbox, a WebSocket handshake or an unscannable body). |
| A request from a sandbox is refused with 403 by the proxy | The sandbox is not registered with the egress (just started, or the orchestrator restarted). It is re-registered on reconcile; retry. |
| Sandbox cannot reach a service on your LAN | By design: private, loopback and link-local destinations are refused. |
| TLS errors from a client inside the sandbox | The client ignores the standard CA environment variables (`SSL_CERT_FILE` and friends). Point it at `/run/pool/ca-bundle.crt`. |
| HTTP/2-only upstream fails | The egress offers HTTP/1.1 only to sandbox clients. |
| `ws://` through the proxy fails | Use `wss://`. |

## Disk and cleanup

Workspace and browser profile volumes (`ws-<key>`, `br-<key>`) are kept for `pool-volume` persistence even when the
sandbox is stopped. List them with `docker volume ls -q | grep -E '^(ws|br)-'`. To free space for a workspace you no
longer need: `docker rm -f sbx-ws-<key>; docker volume rm ws-<key>`.
