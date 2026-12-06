# Contributing

## Setup

Requirements: Node 22 or newer, npm, and Docker (only for the Docker provider and its integration test).

```sh
git clone https://github.com/botpods-dev/sandbox-pools.git
cd sandbox-pools
npm install
```

## Commands

```sh
npm run typecheck    # all workspaces
npm test             # unit tests, fake-platform and fake-Docker suites
npm run build        # bundles the workspaces
```

The Docker integration test needs a Docker host and is skipped unless enabled:

```sh
POOL_IT_DOCKER=1 npx tsx --test providers/docker-compose/test/integration.test.ts
```

To try the Compose bundle from your checkout:

```sh
cd providers/docker-compose
docker compose -f compose.yaml -f compose.build.yaml up -d --build
```

## Rules

- **Protocol changes need a version bump.** Any change to `packages/protocol` that an older peer would misread
  (renamed or removed fields, changed meaning, new required fields, new close codes with new semantics) must increase
  `POOL_PROTOCOL_VERSION` and be called out in the pull request. Purely additive changes (new optional fields, new
  operations only sent to pools that advertise the capability) do not bump it. See [docs/protocol.md](docs/protocol.md).
- Never log secret values, grants, tokens, keys, URLs with credentials, headers or bodies. Log classifiers only.
- Keep the hardening defaults of the Compose provider (read-only root filesystem, dropped capabilities, internal
  networks). Anything that relaxes them needs a clear reason in the pull request and an update to
  [docs/security.md](docs/security.md).
- Add tests with your change. Use `example.com` and obviously fake values in fixtures, never real tokens or hostnames.
- Update the docs when you change behavior, environment variables or error codes.

## Pull requests

Keep them focused, describe the behavior change, and make sure `npm run typecheck` and `npm test` pass.
