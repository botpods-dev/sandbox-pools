/**
 * Identity headers set by the pool egress.
 * The container cannot be the source of these: the pool egress overwrites both
 * before the request reaches the egress core. They are stripped before any
 * placeholder scan and before any upstream fetch.
 */
export const SANDBOX_HEADER = "x-cap-sandbox-name";
export const CONTAINER_HEADER = "x-cap-container-id";

/**
 * Consumer profile marker, set (or deleted) by the pool egress
 * from its own context. Absent means the workspace policy. "browser" selects
 * the browser profile (no placeholders, no secret reads); "mcp" marks a
 * stdio MCP server sandbox, which uses placeholders exactly like a workspace
 * (it is not the browser profile, and it is never the shared-workspace lookup).
 * Any other value is refused. The container cannot choose it: the pool egress
 * always deletes the container's copy before setting its own.
 */
export const CONSUMER_HEADER = "x-cap-consumer";
export const BROWSER_CONSUMER = "browser";
export const MCP_CONSUMER = "mcp";

/**
 * Shared-workspace marker, set (or deleted) by the pool egress
 * from its own context. "shared" loads placeholders through the
 * shared-workspace lookup instead of the per-sandbox one.
 * Any other value is refused. The container cannot choose it: the pool egress
 * always deletes the container's copy before setting its own.
 */
export const WORKSPACE_HEADER = "x-cap-workspace";
export const SHARED_WORKSPACE = "shared";
