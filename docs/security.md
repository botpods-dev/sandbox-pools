# Security and trust model

This page is written for the person operating a pool. It describes what the pool can see, what the platform can ask it
to do, and how the Compose provider isolates sandboxes from each other and from your host.

## Summary

- The pool **connects out**. Nothing listens for connections from the platform or the internet.
- **You are trusted with the data of sessions placed on your pool**: workspace files, browser profiles, the secret
  values your egress swaps in, and values typed into secret fields in a pool browser. That is the point of running
  your own pool, and it is the same trust you give any self-hosted runner.
- **Sandboxes are not trusted.** They have no route out except the egress proxy, never hold real secret values and
  never see the Docker socket, the control network or any key.
- The orchestrator is **root-equivalent on its host** because it drives Docker. Run the pool on a dedicated VM.

## Connectivity

- Outbound HTTPS and a WebSocket upgrade to the platform URL (`https://platform.botpods.app` by default). No inbound ports.
- In the Compose bundle the orchestrator reaches the platform through a CONNECT proxy in the egress service. That
  listener allows only the platform's `host:port` and does not intercept TLS.
- Sandboxes reach the internet only through the egress proxy. Destinations that resolve to private, loopback or
  link-local addresses are refused, including at connect time (so DNS rebinding cannot reach your LAN or the control
  network). Sandboxes therefore cannot reach services on your private network, by design.
  The IPv6 transition prefixes `64:ff9b::/96` (NAT64) and `2002::/16` (6to4) are refused too, because they embed an IPv4
  address. On an IPv6-only host that relies on NAT64/DNS64, sandboxes therefore cannot reach IPv4-only sites.
- Limitation: all sandboxes of one pool share one internal network and can reach each other. One pool is meant to serve
  one trust domain.

## Identity and keys

On first boot the pool generates its keys **locally**: an Ed25519 key for the orchestrator, an Ed25519 signing key and
an X25519 sealing key for the egress. Private keys never leave your host; only public keys are sent at enrollment. The
registration token is single-use and expires after one hour.

They live in the `pool-identity` Docker volume:

| File | Holder |
|---|---|
| `orchestrator.json`, `pool.json` | Orchestrator only. |
| `egress/egress.json` | Egress, mounted read-only with `volume.subpath` so it cannot see the orchestrator's key. |

Protect the volume as you would an SSH private key: do not copy it around, do not bake it into images, and back it up
only to storage you trust. Whoever holds it can act as your pool. If it leaks, revoke the pool in the platform UI and
enroll a new one. Only one orchestrator may use an identity at a time; a second one replaces the first (close code 4409).

## What reaches the egress, and when

Agents and sandboxes only handle **placeholders** (`ph_` followed by 32 lowercase letters or digits). Real values exist
on your host only inside the egress process, only while a request that needs them is in flight.

1. A sandbox sends a request through the proxy. The egress identifies the sandbox by its source IP.
2. For TLS it terminates the connection with a leaf certificate signed by the local CA, then scans URL, headers and body
   for placeholders (bodies up to 10 MiB; larger bodies are not scanned or rewritten).
3. It asks the platform for the allowed hosts of each placeholder and requests the value for each placeholder it will
   use. Every request is signed with the egress key and the answers are encrypted to the egress's sealing key, so only
   the egress process can read them. If the placeholder is not allowed for that host, or the platform has revoked the sandbox's access to it (for example when its run ends),
   the platform refuses and the request fails with `502`.
4. The value replaces the placeholder in the outgoing request. Values in the response are scrubbed before the response
   returns to the sandbox.

To scrub responses, the egress also reads the value of every other live placeholder of the sandbox, even when the
request carries none. Those reads are marked `purpose: "scrub"` in the swap item: the value is used only to scrub the
response and is never placed in a request, so the platform may release it for any host. A request to a host outside
some secret's allowed hosts therefore still works; only the delivery (an item without `purpose`) is restricted to
the secret's allowed hosts.

Properties:

- **No cache.** Every swap is a call to the platform; a sandbox's access to secret values ends when the platform revokes it (for example when its run ends).
- **Fail closed.** Any failure produces a `502`; a placeholder is never forwarded half-swapped or unswapped as a
  fallback for a failed swap.
- **Browser sandboxes never receive swaps.** A placeholder-shaped token in a browser's URL, headers or body is blocked
  with `403`. MCP sandboxes use placeholders like workspaces do.
- **WebSockets:** upgrade requests containing a placeholder are refused (`403`); frames after the upgrade are neither
  scanned nor swapped.
- Client-sent `x-cap-*` headers are stripped; the egress sets identity headers itself.
- Blocked deliveries and unscannable bodies are logged by the egress (`docker compose logs egress`) as classifiers only,
  never URLs, headers, bodies, grants or values.

**You, the operator, can read swapped values**: they exist in the egress process memory, and you control that host and
could attach to the process or change the image. Run the pool on a host you trust with the secrets you let agents use.

## TLS interception CA

- The CA is created per deployment in the `egress-ca` volume. Its **private key never leaves that volume** and is never
  mounted into sandboxes; only the public certificate (`ca.crt`) is published, in a volume mounted read-only into
  sandboxes.
- Inside a sandbox the entrypoint builds a CA bundle (system roots plus this CA) and points `SSL_CERT_FILE`,
  `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `PIP_CERT` at it, and `NODE_EXTRA_CA_CERTS` at the
  certificate. The system trust store is not modified (the root filesystem is read-only).
- The CA is trusted **only inside the sandboxes of this pool**. Do not install it on your hosts or other machines.
- Upstream TLS from the egress is verified against the system roots.
- Deleting the `egress-ca` volume generates a new CA; sandboxes see it on their next start.

## Container isolation

Sandboxes (workspace, browser and mcp) are created with:

- `cap_drop: ALL` and nothing added back (the one exception, in mcp sandboxes, is described below), `no-new-privileges`, a read-only root filesystem with small tmpfs mounts for
  `/tmp`, `/var/tmp` and `/run`, and `init: true`.
- CPU, memory (no swap) and PID limits, from the instance type (or the pool default instance) in [configuration.md](configuration.md#instance-types).
- Attachment to the internal `sandbox` network only (no default route). The proxy variables are a convenience; the network
  is what enforces egress, so a process that ignores them has no route.
- Commands run as the requested user, `1000:1000` by default, through Docker exec.
- Optional **gVisor** (`POOL_RUNTIME=runsc`), recommended for stronger kernel isolation.

**Browser sandboxes** run Chromium with its own sandbox enabled (no `--no-sandbox`). That needs unprivileged user
namespaces, which Docker's default seccomp profile blocks, so browser containers use `seccomp-browser.json`: Docker's
default profile plus exactly those syscalls. This is the one relaxation. `POOL_BROWSER_SECCOMP=unconfined` is a much
larger relaxation. If the host kernel forbids user namespaces, browser tools fail; they never fall back to an
unsandboxed Chromium. A random per-launch credential protects the browser's action service; the orchestrator relays only
the one request type the platform needs, so the profile archive and restore endpoints are unreachable from the platform.

**MCP sandboxes** run one stdio MCP server each, started from the pool image (the same image as workspaces; it ships a
Python virtual environment, Node.js and `uv`, so a server is typically started with `npx`, `uvx` or `python`):

- Disposable: no volume, a read-only root filesystem and a memory-backed `/workspace` that disappears with the container.
  An idle sandbox is destroyed.
- The container's main process is a small launcher. It runs as root with `cap_drop: ALL` and only three capabilities added
  back, `SETUID` and `SETGID` (to drop to `1000:1000`) and `KILL` (to stop the server's process group). The MCP server runs
  as `1000:1000` with no capabilities, under `no-new-privileges`, and it does not inherit the launcher's environment: it
  gets its launch environment (placeholders only), the proxy settings and a path to the interception CA.
- The launch environment contains **placeholders only**, never secret values. The server's requests go through the same
  egress proxy and policy as any other sandbox (internal network, interception, placeholder swap, response scrub); the
  egress asks the platform for a swap exactly as for a workspace. A placeholder is only swapped for hosts the platform
  allows for it.
- A random 32-byte **bridge token** is generated per container by the orchestrator, which keeps it in memory. The token
  appears in the container's environment (`MCP_LAUNCH_TOKEN`, visible to anyone who can inspect the container through the
  Docker API, the same exposure as the browser service token; the orchestrator is the only such holder). It is not in
  labels or the command line, and the platform never sees it. The launcher reads it at startup and removes it from its own
  environment, so neither the adapter nor the MCP server inherits it. The launcher then requires it as the bearer of the
  single start request, so another container on the network cannot start the server first, and as the bearer of every MCP
  request. The orchestrator adds it to every request it relays and overwrites any `Authorization` header the platform
  sent. Because the orchestrator holds the token only in memory, an mcp container that outlives its orchestrator cannot be
  addressed and is removed when the orchestrator starts again.
- The orchestrator relays only `POST`, `GET` and `DELETE` on `/mcp` of the launcher port. The launcher's other endpoints
  (readiness and start) are never reachable through the tunnel.
- As for all sandboxes of a pool, other containers on the internal `sandbox` network can reach the launcher port, but
  without the token they can only learn that it is ready.

### Docker socket

The orchestrator creates containers and volumes, so anything that controls it controls the Docker daemon. The bundle
narrows the exposure:

- The orchestrator talks to a **socket proxy** that allows only the containers, exec, volumes, networks and read-only images
  API groups. It is still root-equivalent: with `POST` allowed, an attacker holding the orchestrator can create a privileged
  container.
- The proxy is reachable only from the orchestrator, over an internal network.
- The orchestrator runs as uid 10001 with no capabilities and a read-only root filesystem, and exposes no port.
- Sandboxes never join the `docker` or `control` networks.

The residual risk is why the host must be **dedicated**. Treat compromise of the orchestrator as compromise of the VM.

## What the platform can ask the pool to do

Over the tunnel the platform can: create, stop, destroy and delete sandboxes and their volumes; run commands and kill
processes in them; read, write, list and stream files in a workspace; fetch from a TCP port of a sandbox (including the
browser action service); and attach or detach sessions. The full list is in [protocol.md](protocol.md). It cannot run
arbitrary Docker commands or reach the host filesystem or your network through the tunnel: the orchestrator only
implements these operations, keyed by a restricted resource key (`^[a-z0-9-]{1,64}$`).

The platform also sends **erasure requests** (`volume.delete`) when data deletion is requested. They may arrive after
the pool reconnects. A revoked pool cannot reconnect: erase its data
manually (see [getting-started.md](getting-started.md#remove-and-revoke)).

## Revocation

Revoking a pool in the platform closes its tunnel (close code 4403) and refuses every later request signed with its
keys. Data already on your host stays there until you remove it.

## Reporting a problem

See [SECURITY.md](../SECURITY.md).
