# Wire protocol and provider interface

For people writing another provider (for example Kubernetes) or debugging a pool. The source of truth is
`packages/protocol/src/protocol.ts` (constants and types), `codec.ts` (frame parsing) and `crypto.ts` (signatures and
sealing). A provider normally does not speak the protocol itself: it implements the `SandboxDriver` interface from
`packages/pool-agent` and reuses the enrollment, tunnel, fencing and egress code.

## Versioning

`POOL_PROTOCOL_VERSION` is currently **1**. The pool sends it in the enrollment request and in the `hello` frame, and
the platform sends its own in `welcome`.

- If the versions are incompatible, the tunnel is closed with code **4400** (`protocol_mismatch`). The pool treats that
  as fatal: it logs that an upgrade is required and stops reconnecting.
- Additive changes (new optional fields, new operations that are only sent to pools advertising a capability) do not
  change the version.
- A breaking change increases the version. Upgrade the pool when a change is announced.
- Contributors: a protocol change that an older peer could misread **must** bump `POOL_PROTOCOL_VERSION`
  ([CONTRIBUTING.md](../CONTRIBUTING.md)).

## Identifiers and formats

| Item | Format |
|---|---|
| Pool id | `sbp_` + 16 hex characters |
| Key id | `sbk_` + 16 hex characters |
| Registration token | `sbpr_` + 43 base64url characters (single use, valid one hour) |
| Run grant | `sbg_` + 43 base64url characters |
| Resource key | `^[a-z0-9-]{1,64}$` |
| Binary values | base64url, no padding (keys, signatures, nonces) |
| `port.fetch.body`, `files.write.base64` | standard base64 |

Resources are `workspace`, `browser` and `mcp` (below). A pool advertises the capabilities it supports in `hello`; the
platform only sends browser operations to a pool that advertises `browser` and mcp operations to a pool that advertises `mcp`. Persistence is `none` (destroyed
when idle) or `pool-volume` (stopped when idle, volume kept).

**Forward compatibility.** Receivers ignore what they do not know: capability strings in `hello.capabilities` and
`status.sandboxes` entries whose `resource` is not a resource they know are dropped instead of failing the frame, so a
peer can introduce a new resource without breaking older peers. Malformed values (a non-string capability, a sandbox entry
missing `key`) are still rejected. A request naming an unknown resource is still rejected by the operation handler.

**`mcp`.** A disposable container that runs one stdio MCP server behind an HTTP adapter listening on port `8080` at path
`/mcp` (`POOL_MCP_SERVICE_PORT`, `POOL_MCP_SERVICE_PATH`). A pool advertises `mcp` only when it implements it.
`sandbox.ensure` with `resource: "mcp"` requires `launch: {command, args, env}` (rejected for other resources):
`command` is 1-512 characters, `args` has at most 100 strings of at most 4096 characters, and `env` has at most 20 entries
whose names match `^[A-Z_][A-Z0-9_]{0,63}$` and whose values are opaque placeholders matching `^ph_[a-f0-9]{32}$`. The pool
never receives secret values for this resource: the egress swaps placeholders for real values on the way out, exactly as
for a workspace, using the same snapshot and swap calls (with `resource: "mcp"`). `validateMcpLaunch` implements these
checks. The operations behave as follows:

- `sandbox.ensure` needs `persistence: "none"` (`pool-volume` is `invalid_args`: there is nothing to keep). It is
  idempotent per key: if a running sandbox was started with the same launch spec the answer is `restored: "warm"`; a
  different spec replaces the sandbox (`"fresh"`). A sandbox that cannot start the server is removed and the call fails.
- `port.fetch` with `resource: "mcp"` relays only `POST`, `GET` and `DELETE` to port `8080`, path `/mcp` (optionally with a
  query string). The pool adds the adapter credential itself and overwrites any `Authorization` the caller sent; the
  response is streamed, so server-sent events are not buffered. Each request, and a response that is still open, counts as
  activity.
- `sandbox.stop`, `sandbox.destroy` and `volume.delete` all remove the sandbox and are idempotent. After `inactivityMs`
  without activity the sandbox is destroyed.
- `sandbox.attach` and `sandbox.detach` fence by epoch like the other resources. `process.*` and `files.*` do not apply
  (`invalid_args`).

## Enrollment and connection

All HTTP calls go to the platform base URL under `/v1/sandbox-pools/connector/`.

1. **Enroll** (`POST .../enroll`). The pool generates an Ed25519 orchestrator key, an Ed25519 egress signing key and an
   X25519 egress sealing key, and sends the token, the protocol version, the connector version and the three **public**
   keys. The reply carries the pool id and the two key ids. The pool stores everything, writing the pool file last so a
   half-finished enrollment is retried cleanly. A spent or expired token is answered with HTTP 401, a revoked pool with 403.
2. **Challenge** (`POST .../challenge`, body `{poolId, keyId}`) returns a short-lived `nonce`.
3. **Connect** (`GET .../connect?pool=&key=&nonce=&sig=`, WebSocket upgrade). `sig` is the orchestrator's Ed25519
   signature over `sbp-connect-v1\n{pool}\n{key}\n{nonce}`.
4. The pool sends `hello`; the platform answers `welcome` with the negotiated limits. Frames before `welcome` are ignored.

The pool keeps the socket alive with **WebSocket protocol pings only** (never application frames) and reconnects with
jittered exponential backoff. A newer connection for the same pool replaces the older one with close code 4409.

### Close codes

| Code | Name | Pool behavior |
|---|---|---|
| 4400 | `protocol_mismatch` | Fatal: stop, upgrade. |
| 4403 | revoked | Fatal: stop and wait for re-enrollment. |
| 4409 | replaced | Another process owns the identity; back off and retry. |

### Signed requests (egress)

The egress calls `POST .../egress/snapshot` and `POST .../egress/swap` with headers `sbp-key-id`, `sbp-timestamp`
(milliseconds), `sbp-nonce` and `sbp-signature`. The signature is Ed25519 over
`sbp-req-v1\n{METHOD}\n{path}\n{timestamp}\n{nonce}\n{sha256hex(body)}` where `path` is the URL pathname. The accepted
clock window is +/- 60 seconds and each nonce is single use. Answers containing secret material are sealed to the
egress X25519 key (ephemeral X25519, HKDF-SHA-256 with info `sbp-seal-v1`, AES-256-GCM, with additional authenticated
data bound to the pool). A bearer token is never used.

A swap item is `{sessionId, grant, secret, runId, host, revision, purpose?}`. `purpose` is absent for a delivery (the
value will be placed in the outgoing request to `host`) and is exactly `"scrub"` when the value is only needed to
scrub the response and is never placed in a request. A platform may release a `"scrub"` value for any host, while a
delivery should be released only for hosts allowed for that secret. Deliveries never carry the field, so they work
unchanged with a platform that does not know it. When such a platform refuses a scrub item, the pool agent retries it
once without `purpose` (a plain host-scoped read), which is the behaviour before this field existed.

## Frames

Text frames are JSON; binary frames carry stream chunks as `[u32 big-endian header length][UTF-8 JSON header][payload]`.

| Frame | Direction | Shape |
|---|---|---|
| `hello` | pool to platform, first | `{t, protocol, version, driver, capabilities, capacity:{max, active}, instances?}` |
| `welcome` | platform to pool | `{t, protocol, poolId, limits}` |
| `req` | platform to pool | `{t, id, op, args, deadlineMs?}` |
| `res` | pool to platform | `{t, id, ok:true, result}` or `{t, id, ok:false, error:{code, message}}` |
| `chunk` (binary) | either | header `{t:"chunk", id, seq, stream:"stdout"\|"stderr"\|"data"}` then payload |
| `end` | producer | `{t, id}` closes a stream |
| `credit` | consumer to producer | `{t, id, bytes}` flow control |
| `cancel` | platform to pool | `{t, id}` |
| `status` | pool to platform | `{t, capacity, sandboxes:[{resource, key, running}]}`, at most every 10 seconds |

`hello.instances` is the optional list of sandbox sizes the pool offers, `{name, cpus, memoryMb, pids?}` per entry
(`name` matches `^[a-z0-9][a-z0-9._-]{0,63}$`; `cpus` 0.01 to 256; `memoryMb` integer 64 to 1048576; `pids` integer 16 to
1048576). Names are unique and there are at most 32 entries. Absent means the pool did not report sizes, and the platform
keeps what it last stored. `sandbox.ensure.instance` names one of them; a pool that does not know the name fails the
call with `invalid_args` and `unknown instance type: <name>`, and when `instance` is omitted the pool uses its own
default. Adding the optional field needs no protocol version change.

A streaming operation answers with one `res ok:true`, then chunks, then `end`. If the stream fails or is cancelled after
that, the pool sends a **second** `res` with `ok:false` for the same id and no `end`. A `cancel` before any `res` is
answered with `res ok:false` and code `cancelled`.

### Limits

| Limit | Value |
|---|---|
| Text frame | 1 MiB |
| Chunk payload | 256 KiB |
| Requests in flight | 64 |
| Stream window (initial credit) | 1 MiB per stream |
| Request deadline | default 60 s, maximum 15 min |
| `process.wait` stdout / stderr, `files.read` / `files.write` | 64 KiB each |
| Browser request body / reply | 256 KiB / 16 MiB |
| Status frame rate | at most once per 10 s |

The limits actually in force are in `welcome.limits`.

## Operations

| Op | Args | Result |
|---|---|---|
| `sandbox.ensure` | `{resource, key, persistence, inactivityMs, instance?, launch?}` | `{restored:"fresh"\|"warm"\|"volume", startMs, readyMs}` |
| `sandbox.attach` | `{resource, key, sessionId, epoch}` | `{}` |
| `sandbox.detach` | `{resource, key, sessionId, epoch}` | `{detached, stale, killed}` |
| `sandbox.stop` | `{resource, key}` | `{stopped}` |
| `sandbox.destroy` | `{resource, key}` | `{}` |
| `volume.delete` | `{resource, key}` | `{deleted}` (idempotent) |
| `process.spawn` | `{key, argv, cwd?, env?, user?, timeoutSeconds?, context?:{sessionId, epoch}}` | `{processId}` |
| `process.wait` | `{key, processId}` | `{stdout, stderr, exitCode}` |
| `process.kill` | `{key, processId, signal?}` | `{}` |
| `files.read` / `files.write` | `{key, path}` / `{key, path, base64}` | `{base64}` / `{}` |
| `files.list` / `files.info` | `{key, path}` | `{entries}` / `{path, size}` |
| `files.stream` | `{key, path}` | `{}` then `data` chunks |
| `port.fetch` | `{resource?, key, port, method, path, headers, body?}` | `{status, headers}` then `data` chunks |

Semantics a provider must respect:

- **Epoch fencing.** `sandbox.attach` records that a session runs on a sandbox with an epoch. A newer epoch supersedes the
  older attachment and kills the old execution's tagged jobs; an attach with an older epoch is a no-op. `process.spawn`
  with a context epoch that is not the attached one fails with `stale_epoch`. `sandbox.detach` kills only the jobs of that
  session and epoch; a detach with any other epoch returns `stale: true`. Attachments do not survive container
  restarts, so the platform sends `sandbox.attach` after every `sandbox.ensure`. The shared `FenceTable` implements this.
- **Idle.** After `inactivityMs` without activity a `pool-volume` sandbox is stopped (volume kept) and a `none` sandbox is
  destroyed with its volume.
- **Process ids** do not survive a provider restart; `process.wait` and `process.kill` for an unknown id fail with
  `sandbox_not_found`.
- **Capacity.** Return `pool_capacity` when starting another sandbox would exceed the configured maximum, and report
  `capacity` in `hello` and `status`.
- **`volume.delete`** may arrive after the pool reconnects. Make it idempotent.
- **Browser.** The browser transport is `port.fetch` with `resource: "browser"` to the action service port `3000`. The
  provider must add the service credential itself and relay only `POST /v1`.
- **MCP.** The mcp transport is `port.fetch` with `resource: "mcp"` to port `8080`, path `/mcp`; see above. The provider
  keeps the adapter credential to itself and streams responses.
- Missing or oversized files are `invalid_args`.

## Error codes

`pool_offline`, `pool_revoked`, `pool_capacity`, `protocol_mismatch`, `command_timeout`, `cancelled`,
`sandbox_not_found`, `stale_epoch`, `volume_missing`, `restore_failed`, `invalid_args`, `frame_too_large`, `internal`.
See [troubleshooting.md](troubleshooting.md) for what each means to an operator. `volume_missing` is reserved: a provider
that can tell a required persistent volume is gone may raise it; the Docker provider recreates an empty volume and answers
`restored: "fresh"`.

## The driver interface

A provider implements `SandboxDriver` (`packages/pool-agent/src/driver.ts`):

```ts
interface SandboxDriver {
  readonly name: string;                  // reported in hello.driver
  readonly capabilities: PoolCapability[]; // "workspace" plus optionally "browser" and "mcp"
  readonly instances?: PoolInstanceType[]; // sizes offered; reported in hello.instances when set
  start(): Promise<void>;                 // before first connect: reconcile from provider state
  stop(): Promise<void>;
  capacity(): PoolCapacity;               // { max, active }
  sandboxes(): StatusFrame["sandboxes"];
  onChange: (() => void) | null;          // call when capacity or sandbox state changes
  invoke<O extends PoolOp>(op: O, args: PoolOpArgs[O], ctx: OpContext): Promise<OpOutput<O>>;
}
```

- `invoke` handles one operation. It throws `DriverError(code, message)` to produce a typed error; any other exception
  becomes `internal`. `ctx.signal` is aborted on `cancel`, deadline expiry or tunnel loss.
- Streaming operations return `{ result, body }` where `body` is an `AsyncIterable<Uint8Array>` the tunnel sends as
  `data` chunks respecting credit.
- Derive state from the provider (labels, annotations), not from local files, so a restart reconciles correctly.
- The package also provides the connector (`Connector`), enrollment and identity storage, the egress proxy with TLS
  interception, `FenceTable` and the platform client. The Docker Compose provider
  (`providers/docker-compose/src`) is the reference implementation: `docker-driver.ts` for workspaces,
  `browser-sandbox.ts` for browsers, `mcp-sandbox.ts` for mcp sandboxes, `orchestrator.ts` for the wiring.
