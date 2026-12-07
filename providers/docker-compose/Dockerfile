# syntax=docker/dockerfile:1
# Sandbox pool image: ONE image, ROLE=orchestrator|egress|workspace|mcp|browser|init (see entrypoint.sh).
# Build context is the repository root (compose does this for you):
#   docker build -f providers/docker-compose/Dockerfile -t sandbox-pool:local .

# Base of the `browser` target. Declared before the first FROM: an ARG used in a FROM line must be global.
ARG BROWSER_BASE_IMAGE=mcr.microsoft.com/playwright:v1.65.1-noble@sha256:1507cbfc550a63a6b7396791ca4f00df17beb56342d2447b3f106c306f525579

# ---------- build the connector bundle (orchestrator + egress) ----------
FROM node:22-trixie-slim AS build
WORKDIR /build
COPY package.json package-lock.json tsconfig.base.json ./
COPY packages ./packages
COPY providers ./providers
# The workspace packages resolve through the lockfile-pinned install; only esbuild's output ships.
RUN npm ci --ignore-scripts --no-audit --no-fund \
	&& node_modules/.bin/esbuild providers/docker-compose/src/main.ts \
		--bundle --platform=node --target=node22 --format=esm --minify-syntax \
		--banner:js='import {createRequire as __cr} from "node:module"; const require = __cr(import.meta.url);' \
		--outfile=/out/main.js

# ---------- browser image (`--target browser`) ----------
# Pinned Playwright base, lockfile-pinned client and build-time checks; ships images/browser/service as is. It sits
# before the final stage on purpose: a plain `docker build` still produces the pool image.
FROM ${BROWSER_BASE_IMAGE} AS browser
WORKDIR /srv/browser
RUN apt-get update && apt-get install -y --no-install-recommends libnss3-tools && rm -rf /var/lib/apt/lists/*
COPY images/browser/package.json images/browser/package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund \
	&& node -e "const p=require('playwright-core/package.json'); if(p.version!=='1.65.1'){throw new Error('client/image version mismatch '+p.version)}" \
	&& node -e "if(Number(process.versions.node.split('.')[0])<18) throw new Error('node>=18 required by the pinned tar dependency, got '+process.version)"
RUN node --input-type=module -e 'import { chromium } from "playwright-core"; import fs from "node:fs"; import path from "node:path"; import cp from "node:child_process"; const executable = chromium.executablePath(); fs.accessSync(executable, fs.constants.X_OK); fs.accessSync(path.join(path.dirname(executable), "chrome_sandbox"), fs.constants.X_OK); cp.execFileSync(executable, ["--version"], {stdio:"inherit"});'
RUN command -v certutil
COPY images/browser/service/ ./service/
COPY providers/docker-compose/entrypoint.sh /opt/pool/entrypoint.sh
COPY providers/docker-compose/pool-fs.sh /usr/local/bin/pool-fs
# /profile is the mount point of the br-<key> volume (a new named volume copies this ownership on first use).
RUN chmod 755 /opt/pool/entrypoint.sh /usr/local/bin/pool-fs \
	&& mkdir -p /profile && chown 1000:1000 /profile && chmod 700 /profile
ENV ROLE=browser
USER 1000:1000
ENTRYPOINT ["/opt/pool/entrypoint.sh"]

# ---------- pool image (workspace + orchestrator + egress roles) ----------
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2

RUN apt-get update \
	&& apt-get install -y --no-install-recommends \
		bash \
		ca-certificates \
		coreutils \
		curl \
		passwd \
		python3 \
		python3-venv \
		nodejs \
		npm \
	&& rm -rf /var/lib/apt/lists/* \
	&& groupadd --gid 1000 agent \
	&& useradd --uid 1000 --gid 1000 --no-create-home --home-dir /workspace --shell /bin/bash agent \
	&& mkdir -p /workspace /tmp \
	&& chown 1000:1000 /workspace \
	&& chmod 755 /workspace \
	&& chmod 1777 /tmp

RUN test -x /usr/bin/curl \
	&& /usr/bin/curl --version \
	&& test -x /usr/bin/python3

# Shared managed runtimes for workspace commands and isolated local MCP instances (from images/workspace).
COPY images/workspace/local-mcp-requirements.txt /opt/local-mcp-requirements.txt
RUN python3 -m venv /opt/mcp \
	&& /opt/mcp/bin/pip install --no-cache-dir --require-hashes -r /opt/local-mcp-requirements.txt \
	&& node --version && npm --version && /opt/mcp/bin/uv --version \
	&& /opt/mcp/bin/python -c 'import mcp_proxy, aiohttp'
COPY images/workspace/local_mcp_launcher.py /opt/local_mcp_launcher.py
RUN chmod 644 /opt/local_mcp_launcher.py

# Connector runtime. The workspace tooling above uses the distro nodejs; the connector needs Node >= 22, so it ships
# its own binary under /opt/pool and never touches the PATH of agent commands.
COPY --from=build /usr/local/bin/node /opt/pool/node
COPY --from=build /out/main.js /opt/pool/dist/main.js
COPY providers/docker-compose/entrypoint.sh /opt/pool/entrypoint.sh
COPY providers/docker-compose/pool-fs.sh /usr/local/bin/pool-fs
# Read by the orchestrator when it starts browser sandboxes (POOL_BROWSER_SECCOMP).
COPY providers/docker-compose/seccomp-browser.json /opt/pool/seccomp-browser.json
# Volume mount points owned by the unprivileged service user (named volumes copy this ownership on first use).
RUN chmod 755 /opt/pool/entrypoint.sh /usr/local/bin/pool-fs \
	&& mkdir -p /identity /egress-ca /pool-ca \
	&& chown 10001:10001 /identity /egress-ca /pool-ca \
	&& chmod 700 /identity /egress-ca \
	&& chmod 755 /pool-ca

WORKDIR /workspace
USER root
ENTRYPOINT ["/opt/pool/entrypoint.sh"]
# Workspace role default; orchestrator/egress ignore it.
CMD ["sleep", "infinity"]
