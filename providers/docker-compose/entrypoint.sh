#!/bin/sh
# One image, several roles (orchestrator, egress, init, workspace, browser, mcp). ROLE selects what runs.
set -eu

case "${ROLE:-}" in
  orchestrator|egress)
    exec /opt/pool/node /opt/pool/dist/main.js
    ;;

  init)
    # One-shot (compose service `identity-init`, runs as root): create the identity layout so that the egress can
    # mount ONLY the egress subdirectory read-only, and hand the volumes to the unprivileged service user.
    mkdir -p /identity/egress
    chown 10001:10001 /identity /identity/egress
    chmod 700 /identity /identity/egress
    exit 0
    ;;

  workspace)
    # Root without capabilities (cap-drop ALL, read-only rootfs). The rootfs cannot be modified, so instead of
    # `update-ca-certificates` we build a combined bundle on the /run tmpfs. The sandbox environment (set when the
    # container is created, so docker exec sees it too) points SSL_CERT_FILE / REQUESTS_CA_BUNDLE / CURL_CA_BUNDLE /
    # GIT_SSL_CAINFO / PIP_CERT at it, and NODE_EXTRA_CA_CERTS at the CA certificate itself.
    mkdir -p /run/pool
    if [ -f /etc/pool-ca/ca.crt ]; then
      cat /etc/ssl/certs/ca-certificates.crt /etc/pool-ca/ca.crt > /run/pool/ca-bundle.crt
    else
      cp /etc/ssl/certs/ca-certificates.crt /run/pool/ca-bundle.crt
      echo "warning: /etc/pool-ca/ca.crt missing; HTTPS through the egress will not verify" >&2
    fi
    chmod 644 /run/pool/ca-bundle.crt
    exec "$@"
    ;;

  browser)
    # Runs as 1000:1000 straight from the container spec (cap-drop ALL, read-only rootfs): nothing here needs root.
    # Three tmpfs mounts, owned by the browser user, are filled at start so the rootfs can stay read-only:
    #   /etc/browser-ca                  the interception CA at the path images/browser/service/ca-trust.mjs reads
    #   /etc/chromium/policies/managed (+ /etc/opt/chrome/... and /etc/opt/chrome_for_testing/...)   a managed Chromium policy that fixes the proxy.
    # Chromium never sees proxy environment variables (the service passes an allowlisted env), so the proxy is policy.
    # Without the CA or a valid proxy value the browser fails closed: it does not start.
    ca=/etc/browser-ca/pool-ca.crt
    if [ ! -f /etc/pool-ca/ca.crt ]; then
      echo "ROLE=browser: /etc/pool-ca/ca.crt is missing; refusing to start without the interception CA" >&2
      exit 70
    fi
    cp /etc/pool-ca/ca.crt "$ca"
    case "${POOL_PROXY_SERVER:-}" in
      ""|*[!A-Za-z0-9.:-]*) echo "ROLE=browser: POOL_PROXY_SERVER is missing or malformed" >&2; exit 70 ;;
    esac
    policy="{\"ProxyMode\":\"fixed_servers\",\"ProxyServer\":\"${POOL_PROXY_SERVER}\",\"ProxyBypassList\":\"\",\"DnsOverHttpsMode\":\"off\",\"BrowserSignin\":0,\"MetricsReportingEnabled\":false}"
    for dir in /etc/chromium/policies/managed /etc/opt/chrome/policies/managed /etc/opt/chrome_for_testing/policies/managed; do
      printf '%s' "$policy" > "$dir/pool-proxy.json"
    done
    mkdir -p /run/pool
    exec node /srv/browser/service/server.mjs
    ;;

  mcp)
    # Root with only SETUID, SETGID and KILL (cap-drop ALL, read-only rootfs, no-new-privileges). The launcher listens on
    # the private service port, starts the MCP server as 1000:1000 when the orchestrator sends /start, and forwards only
    # authenticated requests to it. It is the container's main process: if it ends, the container ends.
    exec /opt/mcp/bin/python -I /opt/local_mcp_launcher.py
    ;;

  *)
    echo "ROLE must be one of orchestrator|egress|workspace|browser|mcp (got '${ROLE:-}')" >&2
    exit 64
    ;;
esac
