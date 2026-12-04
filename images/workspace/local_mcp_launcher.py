"""Private launcher. mcp-proxy owns MCP; aiohttp owns HTTP streaming.
Only port 8080 is reachable through McpStdio. The raw adapter is loopback-only.
The bridge token remains in the root launcher's memory, never child env/argv.
"""
import asyncio
import hmac
import json
import os
import signal
import sys
from aiohttp import web, ClientSession, ClientTimeout

MAX_START = 64 * 1024

class Launcher:
    def __init__(self, workdir="/workspace"):
        self.workdir = workdir
        self.token = None
        self.process = None
        self.lock = asyncio.Lock()
        self.http = None

    async def start(self, request):
        async with self.lock:
            if self.token is not None:
                raise web.HTTPConflict(text="already started")
            data = await request.json()
            token = data.get("token")
            command, args, env = data.get("command"), data.get("args"), data.get("env")
            if not isinstance(token, str) or len(token) < 32 or not isinstance(command, str) or not isinstance(args, list) or not isinstance(env, dict):
                raise web.HTTPBadRequest(text="invalid launch configuration")
            # Config comes from the trusted orchestrator, not an untrusted client. Still
            # reject malformed process parameters before allocating a child.
            if not all(isinstance(a, str) for a in args) or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()):
                raise web.HTTPBadRequest(text="invalid process parameters")
            self.token = token
            try:
                options = {"start_new_session": True}
                if os.getuid() == 0:
                    options.update(user=1000, group=1000, extra_groups=[])
                self.process = await asyncio.create_subprocess_exec(
                    sys.executable, "-I", __file__, "--adapter",
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                    env={"PATH": "/opt/mcp/bin:/usr/local/bin:/usr/bin:/bin", "HOME": "/workspace", "LANG": "C.UTF-8"},
                    cwd=self.workdir, **options)
                self.process.stdin.write(json.dumps({"command": command, "args": args, "env": env, "cwd": self.workdir}).encode())
                await self.process.stdin.drain()
                self.process.stdin.close()
                # Adapter initializes the stdio server before opening its port.
                for _ in range(600):
                    if self.process.returncode is not None:
                        raise RuntimeError("adapter exited")
                    try:
                        async with self.http.get("http://127.0.0.1:8081/healthz") as response:
                            if response.status == 204:
                                return web.json_response({"started": True})
                    except (OSError, asyncio.TimeoutError):
                        pass
                    await asyncio.sleep(0.1)
                raise RuntimeError("startup timed out")
            except Exception:
                await self.stop()
                raise web.HTTPBadGateway(text="local MCP startup failed; check command, runtime dependencies and allowed download hosts")

    async def forward(self, request):
        expected = "Bearer " + (self.token or "")
        if self.token is None or not hmac.compare_digest(request.headers.get("Authorization", ""), expected):
            raise web.HTTPUnauthorized(text="unauthorized")
        if self.process is None or self.process.returncode is not None:
            raise web.HTTPBadGateway(text="local MCP exited")
        headers = {k: v for k, v in request.headers.items() if k.lower() not in {"authorization", "host", "content-length", "connection", "transfer-encoding"}}
        try:
            async with self.http.request(request.method, "http://127.0.0.1:8081/mcp", headers=headers,
                    data=request.content.iter_chunked(65536), allow_redirects=False,
                    timeout=ClientTimeout(total=300)) as upstream:
                output_headers = {k: v for k, v in upstream.headers.items() if k.lower() not in {"content-length", "connection", "transfer-encoding"}}
                response = web.StreamResponse(status=upstream.status, headers=output_headers)
                await response.prepare(request)
                async for chunk in upstream.content.iter_chunked(65536):
                    await response.write(chunk)
                await response.write_eof()
                return response
        except (OSError, asyncio.TimeoutError):
            raise web.HTTPBadGateway(text="local MCP transport unavailable")

    async def stop(self):
        if self.process is not None and self.process.returncode is None:
            os.killpg(self.process.pid, signal.SIGTERM)
            try:
                await asyncio.wait_for(self.process.wait(), 5)
            except asyncio.TimeoutError:
                os.killpg(self.process.pid, signal.SIGKILL)
                await self.process.wait()
        self.process = None

    async def lifecycle(self, app):
        self.http = ClientSession(auto_decompress=False, timeout=ClientTimeout(total=2))
        yield
        await self.stop()
        await self.http.close()

    def app(self):
        app = web.Application(client_max_size=MAX_START)
        app.cleanup_ctx.append(self.lifecycle)
        app.router.add_post("/start", self.start)
        app.router.add_route("*", "/mcp", self.forward)
        return app

async def adapter():
    # stdio payload means mapped secrets never enter command lines or disk.
    from mcp.client.stdio import StdioServerParameters
    from mcp_proxy.mcp_server import MCPServerSettings, run_mcp_server
    data = json.loads(sys.stdin.buffer.read(MAX_START + 1))
    child_env = {
        "PATH": "/opt/mcp/bin:/usr/local/bin:/usr/bin:/bin", "HOME": data["cwd"], "LANG": "C.UTF-8",
        # The interception CA is present only when the pool mounted it.
        **({"NODE_EXTRA_CA_CERTS": "/etc/pool-ca/ca.crt",
            "SSL_CERT_FILE": "/etc/pool-ca/ca.crt",
            "REQUESTS_CA_BUNDLE": "/etc/pool-ca/ca.crt"}
           if os.path.isfile("/etc/pool-ca/ca.crt") else {}),
        **data["env"],
    }
    await run_mcp_server(
        MCPServerSettings(bind_host="127.0.0.1", port=8081, initialization_timeout=55, log_level="WARNING"),
        StdioServerParameters(command=data["command"], args=data["args"], env=child_env, cwd=data["cwd"]))

if __name__ == "__main__":
    if sys.argv[1:] == ["--adapter"]:
        asyncio.run(adapter())
    else:
        web.run_app(Launcher().app(), host="0.0.0.0", port=8080, access_log=None, print=None)
