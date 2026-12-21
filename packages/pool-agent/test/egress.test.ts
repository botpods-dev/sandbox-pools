import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import http from "node:http";
import net from "node:net";
import { mkdtemp, readFile, readdir, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import {
  IpRegistry, createPlatformProxy, createRegistryApi, createSandboxProxy, isPublicIp, listen,
} from "../src/egress-proxy";
import { ensureCa, publishCaCert } from "../src/ca";
import { FenceTable } from "../src/fencing";

function rawRequest(opts: { host: string; port: number; localAddress?: string; payload: string }): Promise<string> {
  return new Promise((resolve) => {
    const s = net.connect({ host: opts.host, port: opts.port, localAddress: opts.localAddress });
    let out = "";
    s.on("data", (d) => (out += d.toString("latin1")));
    s.on("error", (e) => resolve(`ERR ${(e as any).code}`));
    s.on("close", () => resolve(out));
    s.on("connect", () => s.write(opts.payload));
    setTimeout(() => s.destroy(), 1500).unref();
  });
}

function httpGetViaProxy(proxyPort: number, url: string, localAddress: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.2", port: proxyPort, localAddress, method: "GET", path: url, headers: { host: new URL(url).host } }, (res) => {
      let body = "";
      res.on("data", (d) => (body += d));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
    });
    req.on("error", reject);
    req.end();
  });
}

describe("egress proxy", () => {
  const servers: http.Server[] = [];
  let registry: IpRegistry;
  let sandboxPort = 0;
  let controlPort = 0;
  let upstreamPort = 0;
  let proxyServer: http.Server;
  let registryApi: http.Server;

  beforeEach(async () => {
    registry = new IpRegistry();
    // upstream "internet" on loopback; the test policy allows it
    const upstream = http.createServer((req, res) => res.end(`hello ${req.headers["x-test"] ?? ""}`));
    upstreamPort = (await listen(upstream, { host: "127.0.0.1", port: 0 })).port;
    proxyServer = createSandboxProxy({ registry, listen: { host: "127.0.0.2", port: 0 }, allowDestination: (ip) => ip === "127.0.0.1" });
    sandboxPort = (await listen(proxyServer, { host: "127.0.0.2", port: 0 })).port;
    registryApi = createRegistryApi(registry);
    controlPort = (await listen(registryApi, { host: "127.0.0.1", port: 0 })).port;
    servers.push(upstream, proxyServer, registryApi);
  });
  afterEach(async () => {
    for (const s of servers.splice(0)) {
      s.closeAllConnections();
      await new Promise<void>((r) => s.close(() => r()));
    }
  });

  it("refuses unregistered source IPs, serves registered ones (HTTP and CONNECT)", async () => {
    const target = `http://127.0.0.1:${upstreamPort}/`;
    const denied = await httpGetViaProxy(sandboxPort, target, "127.0.0.3");
    assert.equal(denied.status, 403);
    const denyConnect = await rawRequest({ host: "127.0.0.2", port: sandboxPort, localAddress: "127.0.0.3", payload: `CONNECT 127.0.0.1:${upstreamPort} HTTP/1.1\r\nHost: x\r\n\r\n` });
    assert.match(denyConnect, /^HTTP\/1\.1 403/);

    registry.set("127.0.0.3", { resource: "workspace", key: "k1" });
    const ok = await httpGetViaProxy(sandboxPort, target, "127.0.0.3");
    assert.equal(ok.status, 200);
    assert.equal(ok.body, "hello ");
    const tunnel = await rawRequest({
      host: "127.0.0.2", port: sandboxPort, localAddress: "127.0.0.3",
      payload: `CONNECT 127.0.0.1:${upstreamPort} HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nx-test: via-connect\r\n\r\n`,
    });
    assert.match(tunnel, /200 Connection Established/);
    assert.match(tunnel, /hello via-connect/);

    registry.delete("127.0.0.3");
    assert.equal((await httpGetViaProxy(sandboxPort, target, "127.0.0.3")).status, 403);
  });

  it("refuses private destinations by default (control network, loopback, link-local)", async () => {
    assert.equal(isPublicIp("8.8.8.8"), true);
    for (const ip of ["127.0.0.1", "10.1.2.3", "172.17.0.2", "192.168.1.1", "169.254.169.254", "::1", "fd00::1", "::ffff:10.0.0.1"]) {
      assert.equal(isPublicIp(ip), false, ip);
    }
    // NAT64 (64:ff9b::/96) and 6to4 (2002::/16) embed an IPv4 address, so the whole prefixes are refused.
    for (const ip of ["64:ff9b::a00:1", "64:ff9b::10.0.0.1", "64:ff9b::808:808", "2002:a00:1::", "2002:c0a8:101::1", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]) {
      assert.equal(isPublicIp(ip), false, ip);
    }
    for (const ip of ["2001:4860:4860::8888", "2606:4700:4700::1111", "64:ff9c::1", "2003::1"]) {
      assert.equal(isPublicIp(ip), true, ip);
    }
    const strict = createSandboxProxy({ registry, listen: { host: "127.0.0.2", port: 0 } });
    const port = (await listen(strict, { host: "127.0.0.2", port: 0 })).port;
    servers.push(strict);
    registry.set("127.0.0.3", { resource: "workspace", key: "k1" });
    const r = await rawRequest({ host: "127.0.0.2", port, localAddress: "127.0.0.3", payload: `CONNECT 127.0.0.1:${controlPort} HTTP/1.1\r\nHost: x\r\n\r\n` });
    assert.match(r, /^HTTP\/1\.1 403/);
  });

  it("registry API is bound to the control address only and manages entries", async () => {
    // reachable on the control interface
    const put = await fetch(`http://127.0.0.1:${controlPort}/v1/registry/10.9.9.9`, {
      method: "PUT", body: JSON.stringify({ resource: "workspace", key: "abc", sessionId: "s1", epoch: 2 }),
    });
    assert.equal(put.status, 200);
    assert.deepEqual(registry.get("10.9.9.9"), { resource: "workspace", key: "abc", sessionId: "s1", epoch: 2 });
    const bad = await fetch(`http://127.0.0.1:${controlPort}/v1/registry/10.9.9.9`, { method: "PUT", body: JSON.stringify({ resource: "x", key: "abc" }) });
    assert.equal(bad.status, 400);
    const list = (await (await fetch(`http://127.0.0.1:${controlPort}/v1/registry`)).json()) as any;
    assert.equal(list.entries.length, 1);
    const full = await fetch(`http://127.0.0.1:${controlPort}/v1/registry`, {
      method: "PUT", body: JSON.stringify({ entries: [{ ip: "10.9.9.8", resource: "browser", key: "z" }] }),
    });
    assert.equal(full.status, 200);
    assert.equal(registry.get("10.9.9.9"), undefined);
    assert.ok(registry.get("10.9.9.8"));
    const del = await fetch(`http://127.0.0.1:${controlPort}/v1/registry/10.9.9.8`, { method: "DELETE" });
    assert.equal(registry.size, 0);
    assert.equal(del.status, 200);

    // NOT reachable on the sandbox-side address, nor through the sandbox proxy port
    assert.equal(await rawRequest({ host: "127.0.0.2", port: controlPort, payload: "GET /v1/registry HTTP/1.1\r\nHost: x\r\n\r\n" }), "ERR ECONNREFUSED");
    const onSandboxPort = await rawRequest({ host: "127.0.0.2", port: sandboxPort, localAddress: "127.0.0.3", payload: "GET /v1/registry HTTP/1.1\r\nHost: x\r\n\r\n" });
    assert.doesNotMatch(onSandboxPort, /"entries"/);
  });

  it("platform proxy only CONNECTs to the allowlisted host:port", async () => {
    const pp = createPlatformProxy({ allow: [`127.0.0.1:${upstreamPort}`] });
    const port = (await listen(pp, { host: "127.0.0.1", port: 0 })).port;
    servers.push(pp);
    const ok = await rawRequest({ host: "127.0.0.1", port, payload: `CONNECT 127.0.0.1:${upstreamPort} HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n` });
    assert.match(ok, /200 Connection Established/);
    assert.match(ok, /hello/);
    const other = await rawRequest({ host: "127.0.0.1", port, payload: `CONNECT 127.0.0.1:${controlPort} HTTP/1.1\r\nHost: x\r\n\r\n` });
    assert.match(other, /^HTTP\/1\.1 403/);
    const plain = await rawRequest({ host: "127.0.0.1", port, payload: `GET http://127.0.0.1:${upstreamPort}/ HTTP/1.1\r\nHost: x\r\n\r\n` });
    assert.match(plain, /^HTTP\/1\.1 405/);
  });
});

describe("egress CA", () => {
  it("generates a CA once; key is 0600 and never published", async () => {
    const root = await mkdtemp(path.join(tmpdir(), "pool-ca-"));
    const caDir = path.join(root, "egress-ca");
    const pubDir = path.join(root, "pool-ca");
    const first = await ensureCa(caDir);
    assert.equal(first.created, true);
    assert.equal((await stat(path.join(caDir, "ca.key"))).mode & 0o777, 0o600);
    const cert = new X509Certificate(first.certPem);
    assert.equal(cert.ca, true);
    assert.ok(cert.verify(cert.publicKey), "self-signed");
    assert.ok(new Date(cert.validTo).getTime() > Date.now() + 365 * 24 * 3600_000);

    await publishCaCert(caDir, pubDir);
    assert.deepEqual(await readdir(pubDir), ["ca.crt"]);
    assert.equal(await readFile(path.join(pubDir, "ca.crt"), "utf8"), first.certPem);
    assert.doesNotMatch(await readFile(path.join(pubDir, "ca.crt"), "utf8"), /PRIVATE/);

    const second = await ensureCa(caDir);
    assert.equal(second.created, false);
    assert.equal(second.certPem, first.certPem);
    assert.equal(second.keyPem, first.keyPem);
  });
});

describe("fence table", () => {
  it("newer epoch supersedes, stale attach ignored, detach fenced by epoch", () => {
    const t = new FenceTable();
    assert.deepEqual(t.attach("k", "s1", 1), {});
    assert.deepEqual(t.attach("k", "s1", 2), { superseded: 1 });
    assert.deepEqual(t.attach("k", "s1", 1), { stale: true });
    assert.equal(t.allows("k", { sessionId: "s1", epoch: 2 }), true);
    assert.equal(t.allows("k", { sessionId: "s1", epoch: 1 }), false);
    assert.equal(t.allows("k", { sessionId: "other", epoch: 1 }), false);
    assert.equal(t.allows("k", undefined), true);
    assert.deepEqual(t.detach("k", "s1", 1), { detached: false, stale: true });
    assert.deepEqual(t.detach("k", "nobody", 1), { detached: false, stale: false });
    assert.deepEqual(t.detach("k", "s1", 2), { detached: true, stale: false });
    assert.deepEqual(t.list("k"), []);
  });
});
