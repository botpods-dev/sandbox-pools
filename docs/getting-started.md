# Getting started

This guide takes you from nothing to an agent running its sandboxes on your own host, using the Docker Compose provider.

## 1. Prepare the host

Use a **dedicated** Linux VM or bare-metal machine (see [security.md](security.md) for why). It needs:

- Docker Engine 25+ and the Docker Compose plugin v2.24+ (`docker compose version`).
- Outbound HTTPS to `https://platform.botpods.app`. No inbound ports are needed.
- `docker-init` (ships with Docker Engine).
- Optional: gVisor (`runsc`) for stronger isolation, see [gVisor](#optional-gvisor).

## 2. Create the pool in the platform

1. Open the platform UI, go to **Environments**, then the **Sandbox pools** tab.
2. Choose **New Pool**, give it a name, then **Create Pool**.
3. Copy the registration token. It starts with `sbpr_`, can be used **once** and is valid for **1 hour**. It is shown
   once; if you lose it, use **Re-enroll** to get a new one.

## 3. Configure

```sh
git clone https://github.com/botpods-dev/sandbox-pools.git
cd sandbox-pools/providers/docker-compose
cp .env.example .env
```

Edit `.env` and set at least:

```
POOL_TOKEN=sbpr_...
```

Everything else has a default; see [configuration.md](configuration.md). Typical first changes are `POOL_MAX_SANDBOXES`
(how many sandboxes may run at once) and `POOL_RUNTIME=runsc`.

## 4. Build and start

No prebuilt images are published yet, so build from the checkout:

```sh
docker compose -f compose.yaml -f compose.build.yaml up -d --build
```

This builds the pool image (used for the orchestrator, the egress proxy and workspace sandboxes) and the browser image
(about 1.5 GB), then starts the services. A workspace-only pool can skip the browser image: remove the `browser-image`
service and its `depends_on` entry from `compose.yaml` and leave `POOL_BROWSER_IMAGE` empty.

### Using your own registry

To install on several machines without cloning the repository on each, build once and push to a registry you control:

```sh
scripts/build-images.sh --tag 0.1.0 --push registry.example.com/acme
```

The script prints the two lines to put in `.env`:

```
POOL_IMAGE=registry.example.com/acme/sandbox-pool:0.1.0
POOL_BROWSER_IMAGE=registry.example.com/acme/sandbox-pool-browser:0.1.0
```

On a target machine copy only `compose.yaml` and `.env.example`, create `.env` with those lines and `POOL_TOKEN`, then:

```sh
docker compose pull
docker compose up -d --no-build
```

## 5. Verify enrollment

```sh
docker compose ps
docker compose logs -f orchestrator
```

On first boot the orchestrator generates its keys, enrolls with the token and connects the tunnel. Within seconds the
pool shows **Online** in the platform UI and the logs show the tunnel connecting. The orchestrator and egress services
should be `running` (egress `healthy`).

Once the pool is online, **remove `POOL_TOKEN` from `.env`**. Keys are stored in the `pool-identity` volume and restarts
never need the token again. If enrollment fails, see [troubleshooting.md](troubleshooting.md).

## 6. Assign the pool to an agent

In the platform UI, open the agent and pick your pool in its **Environment** selector. New sessions of that agent run
their workspace (and browser, if the pool has the browser image) on your host. Existing sessions keep the sandbox they
started with.

To confirm, start a session and run `docker ps --filter label=sandbox-pool.pool` on the host: you will see a `sbx-ws-...`
container.

## Optional: gVisor

```sh
sudo apt-get install -y runsc            # see https://gvisor.dev/docs/user_guide/install/
sudo runsc install                       # registers the runtime in /etc/docker/daemon.json
sudo systemctl restart docker
docker run --rm --runtime=runsc hello-world
echo 'POOL_RUNTIME=runsc' >> .env
docker compose up -d
```

New sandboxes use gVisor. Running sandboxes keep their runtime until they are recreated (after an idle stop, or
`docker rm -f` them; volumes survive).

## Upgrade

```sh
# from a checkout
git pull
docker compose -f compose.yaml -f compose.build.yaml up -d --build

# from your own registry: set the new tags in .env, then
docker compose pull && docker compose up -d --no-build
```

Orchestrator and egress are recreated; the identity, CA and workspace volumes are kept. Running sandboxes are not
touched and are picked up again from their labels. Sandboxes pick up the new image the next time they are recreated.
While the orchestrator restarts, new requests from the platform fail with `pool_offline`.

The tunnel protocol is versioned (`POOL_PROTOCOL_VERSION`, currently 1). The platform accepts a pool only when the
protocol matches. When a protocol change is announced, upgrade within the announced window; see [protocol.md](protocol.md#versioning).

## Re-enroll

Re-enrolling replaces the pool's keys; the previous orchestrator is disconnected. On an existing deployment:

```sh
docker compose down
docker volume rm sandbox-pool_pool-identity
# put the new token in .env
docker compose up -d
docker compose restart egress      # so it reads the new keys
```

## Remove and revoke

Revoke the pool in the platform UI first so its keys are retired and it can no longer connect. Then erase the data on
the host. The platform asks the pool to delete workspaces when data deletion is requested; a **revoked or offline pool
cannot receive those requests**, so erase manually:

```sh
docker compose down                                          # stops orchestrator and egress; sandboxes keep running
docker ps -aq --filter label=sandbox-pool.pool | xargs -r docker rm -f
docker volume ls -q | grep -E '^(ws|br)-' | xargs -r docker volume rm   # all workspaces and browser profiles
docker compose down -v                                       # identity, egress CA, pool CA
docker network rm sandbox-pool-sandbox sandbox-pool-control sandbox-pool-docker sandbox-pool-outside 2>/dev/null || true
```

To erase a single workspace: `docker rm -f sbx-ws-<key>; docker volume rm ws-<key>`.

## Backup

Workspaces live in Docker volumes named `ws-<key>` (browser profiles in `br-<key>`). Back them up while the sandbox is
stopped, or accept a crash-consistent copy:

```sh
docker run --rm -v ws-<key>:/data:ro -v "$PWD":/backup debian:trixie-slim tar czf /backup/ws-<key>.tgz -C /data .
# restore into an empty volume
docker run --rm -v ws-<key>:/data -v "$PWD":/backup debian:trixie-slim tar xzf /backup/ws-<key>.tgz -C /data
```

Also back up the `sandbox-pool_pool-identity` volume if you want to avoid re-enrolling after losing the host (re-enrolling
with a new token also works).
