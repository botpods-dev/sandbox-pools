// Type shim: some server WebSocket implementations require accept() before use. Satisfies the type checker only;
// that code path is not used by the pool.
interface WebSocket {
  accept(): void;
}
