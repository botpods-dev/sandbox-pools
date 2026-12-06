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

Properties:

- **No cache.** Every swap is a call to the platform; a sandbox's access to secret values ends when the platform revokes it (for example when its run ends).
- **Fail closed.** Any failure produces a `502`; a placeholder is never forwarded half-swapped or unswapped as a
  fallback for a failed swap.
- **Browser sandboxes never receive swaps.** A placeholder-shaped token in a browser's URL, headers or body is blocked
  with `403`.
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

Sandboxes (workspace and browser) are created with:

- `cap_drop: ALL` and nothing added back, `no-new-privileges`, a read-only root filesystem with small tmpfs mounts for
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
