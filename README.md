# Sandbox pools

A sandbox pool lets you run your agents' sandboxes on **your own machines** instead of the platform's hosted
infrastructure. The platform ([https://platform.botpods.app](https://platform.botpods.app)) keeps running the agents and
their configuration; the pool provides the places where agent commands execute, where workspace files live and where
network traffic leaves.

The pool is a **client** of the platform. You run it; it connects out. Nothing needs to listen for inbound connections.

- It **enrolls** once with a one-time registration token and generates its own keys locally.
- It keeps an **outbound WebSocket tunnel** to the platform and starts, stops and talks to sandbox containers when the platform asks.
- It runs a local **egress proxy** that is the only way out for sandboxes. Agents only ever see secret placeholders;
  the proxy swaps them for real values on the way to the allowed host and scrubs the values from responses.

This repository contains the wire protocol, the pool agent library, the egress logic, the images and the first provider,
**Docker Compose**. Other providers (for example Kubernetes) can be written against the same protocol; see
[docs/protocol.md](docs/protocol.md).

## Architecture

```mermaid
flowchart LR
  P["Platform<br/>platform.botpods.app"]
  subgraph host["Your host (dedicated VM)"]
    O["orchestrator<br/>(pool agent + Docker driver)"]
    E["egress proxy<br/>TLS interception, secret swap"]
    D["socket-proxy<br/>filtered Docker API"]
    S1["sandbox (workspace)"]
    S2["sandbox (browser)"]
  end
  Net["Internet"]
  O -- "outbound wss tunnel (via egress CONNECT)" --> P
  O -- "start / stop / exec" --> D
  D --> S1
  D --> S2
  S1 -- "HTTP(S) proxy, internal network only" --> E
  S2 --> E
  E -- "secret swap requests (signed)" --> P
  E --> Net
```

The text version, from the pool's point of view:

```
platform  <-- wss, outbound only --  orchestrator ---- Docker API ---> socket-proxy ---> docker.sock
                                         |   (IP -> sandbox registry)
                                         v
sandboxes (internal network, no route out) ---- HTTP(S) proxy ----> egress ---> internet
```

| Service | Role |
|---|---|
| `orchestrator` | Enrolls with the platform, holds the tunnel, creates and runs sandbox containers through Docker. |
| `egress` | Forward proxy for sandboxes, TLS interception with a local CA, secret placeholder swap, relay for the orchestrator's platform traffic. |
| `socket-proxy` | Filters the Docker API so the orchestrator only reaches the endpoints it needs. |
| sandboxes | One container per workspace (and per browser, and per MCP server), created on demand on an internal network with no route out except the egress proxy. |

Details: [docs/security.md](docs/security.md).

## Requirements

- A **dedicated** Linux VM or bare-metal host. The orchestrator controls the Docker daemon, which is root on that host
  ([docs/security.md](docs/security.md)). Do not share it with other workloads, databases or secrets.
- Docker Engine 25 or newer and the Docker Compose plugin **v2.24 or newer** (`docker compose version`).
- Outbound HTTPS from the host to `https://platform.botpods.app`. No inbound ports.
- Disk for workspace volumes (one per workspace); the browser image is about 1.5 GB.
- Optional: [gVisor](https://gvisor.dev) (`runsc`) for stronger isolation. Browser sandboxes need a kernel that allows
  unprivileged user namespaces.
- To build the images: a checkout of this repository and Docker (no local Node needed for the Compose install).

## Quick start

1. In the platform UI open **Environments**, then the **Sandbox pools** tab, and create a pool. Copy the registration
   token (`sbpr_...`). It is valid for one hour and can be used once.
2. On the host:

   ```sh
   git clone https://github.com/botpods-dev/sandbox-pools.git
   cd sandbox-pools/providers/docker-compose
   cp .env.example .env
   $EDITOR .env        # set POOL_TOKEN=sbpr_...
   docker compose -f compose.yaml -f compose.build.yaml up -d --build
   docker compose logs -f orchestrator
   ```

3. The pool shows **Online** in the platform within seconds. Remove `POOL_TOKEN` from `.env`; the keys now live in a
   Docker volume.
4. Assign the pool to an agent in the platform UI. Its sessions then run on your machines.

No prebuilt images are published yet. You can build once and push to your own registry, then point `POOL_IMAGE` and
`POOL_BROWSER_IMAGE` at it; see [docs/getting-started.md](docs/getting-started.md).

## Documentation

| Doc | Contents |
|---|---|
| [docs/getting-started.md](docs/getting-started.md) | End-to-end setup, verification, upgrade, removal. |
| [docs/configuration.md](docs/configuration.md) | Every environment variable. |
| [docs/security.md](docs/security.md) | Trust model, keys, secrets, isolation. |
| [docs/protocol.md](docs/protocol.md) | Wire protocol and the driver interface, for writing another provider. |
| [docs/troubleshooting.md](docs/troubleshooting.md) | Error codes, log messages and fixes. |
| [providers/docker-compose/README.md](providers/docker-compose/README.md) | Operator reference for the Docker Compose provider. |

## Repository layout

| Path | Package | Contents |
|---|---|---|
| `packages/protocol` | `@botpods-dev/sandbox-pool-protocol` | Wire protocol: constants, frames, token formats, limits, codec, crypto. |
| `packages/egress-core` | `@botpods-dev/sandbox-pool-egress` | Placeholder swap, response scrubbing, egress policy. |
| `packages/pool-agent` | `@botpods-dev/sandbox-pool-agent` | Enrollment and identity, tunnel connector, egress proxy and TLS interception, fencing, the `SandboxDriver` interface, platform client. |
| `providers/docker-compose` | `@botpods-dev/sandbox-pool-docker-compose` | Orchestrator, Docker driver, Dockerfile, Compose files, seccomp profile, entrypoint, build script. |
| `images/browser` | | Browser action service used inside the browser sandbox image. |
| `images/workspace` | | Launcher that runs one stdio MCP server as streamable HTTP; it is the main process of an MCP sandbox (`ROLE=mcp` of the pool image) and ships in the pool image. |

## Development

Node 22 or newer is expected.

```sh
npm install
npm run typecheck
npm test
npm run build
```

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability see [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE).
