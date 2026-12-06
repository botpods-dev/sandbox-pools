import type {
  PoolCapability,
  PoolCapacity,
  PoolErrorCode,
  PoolInstanceType,
  PoolOp,
  PoolOpArgs,
  PoolOpResult,
  StatusFrame,
} from "@botpods-dev/sandbox-pool-protocol";

/** Typed error a driver throws; the tunnel maps it to `res.error`. */
export class DriverError extends Error {
  constructor(readonly code: PoolErrorCode, message: string) {
    super(message);
    this.name = "DriverError";
  }
}

export interface OpContext {
  /** Aborted on `cancel`, deadline expiry or tunnel loss. */
  signal: AbortSignal;
}

/** Result of an op; streaming ops also return a body that the tunnel sends as `data` chunks. */
export interface OpOutput<O extends PoolOp = PoolOp> {
  result: PoolOpResult[O];
  body?: AsyncIterable<Uint8Array>;
}

/**
 * Everything the tunnel needs from a provider. Docker implements it today; a Kubernetes provider
 * implements the same interface and reuses everything in this package.
 */
export interface SandboxDriver {
  /** Reported in `hello.driver`. */
  readonly name: string;
  readonly capabilities: PoolCapability[];
  /** Sizes this pool offers; reported in `hello.instances` when set. */
  readonly instances?: PoolInstanceType[];
  /** Run once before the first connect (e.g. reconcile from provider state). */
  start(): Promise<void>;
  stop(): Promise<void>;
  capacity(): PoolCapacity;
  sandboxes(): StatusFrame["sandboxes"];
  /** Called by the driver whenever capacity or sandbox state changed (throttled by the tunnel). */
  onChange: (() => void) | null;
  invoke<O extends PoolOp>(op: O, args: PoolOpArgs[O], ctx: OpContext): Promise<OpOutput<O>>;
}
