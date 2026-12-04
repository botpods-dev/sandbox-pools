import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { after, before, describe, it } from "node:test";
import { httpJson } from "../src/transport";

/**
 * The orchestrator sits on internal Docker networks with no DNS for public names: every platform request must go
 * through the egress CONNECT proxy, which resolves the host. Regression: httpJson used to dial the host itself.
 */
describe("httpJson through a CONNECT proxy", () => {
  const connects: string[] = [];
  let upstream: http.Server;
  let proxy: http.Server;
  let proxyUrl = "";

  before(async () => {
    upstream = http.createServer((req, res) => {
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ path: req.url, host: req.headers.host }));
    });
    await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
    const upstreamPort = (upstream.address() as net.AddressInfo).port;
    // Resolves every target to the local upstream, so the target host itself never needs to exist.
    proxy = http.createServer((_req, res) => res.writeHead(405).end());
    proxy.on("connect", (req, socket) => {
      connects.push(req.url ?? "");
      const up = net.connect(upstreamPort, "127.0.0.1", () => {
        socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        up.pipe(socket);
        socket.pipe(up);
      });
      up.on("error", () => socket.destroy());
      socket.on("error", () => up.destroy());
    });
    await new Promise<void>((r) => proxy.listen(0, "127.0.0.1", r));
    proxyUrl = `http://127.0.0.1:${(proxy.address() as net.AddressInfo).port}`;
  });

  after(async () => {
    proxy.closeAllConnections();
    upstream.closeAllConnections();
    await new Promise<void>((r) => proxy.close(() => r()));
    await new Promise<void>((r) => upstream.close(() => r()));
  });

  it("sends the request over the proxied socket and never resolves the target host locally", async () => {
    const res = await httpJson("http://platform.invalid:8080/v1/enroll", { body: { a: 1 } }, { proxy: proxyUrl });
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, { path: "/v1/enroll", host: "platform.invalid:8080" });
    assert.deepEqual(connects, ["platform.invalid:8080"]);
  });
});
