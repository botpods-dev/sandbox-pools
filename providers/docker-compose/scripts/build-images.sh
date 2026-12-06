#!/usr/bin/env bash
# Build the pool image and the browser image from the repository root with explicit tags.
#
#   scripts/build-images.sh [--tag <tag>] [--push <registry/prefix>] [--no-browser]
#
# Examples:
#   scripts/build-images.sh                                   # sandbox-pool:<connector version>, sandbox-pool-browser:<same> (local)
#   scripts/build-images.sh --tag 0.2.0 --push registry.example.com/acme
#
# Prints the POOL_IMAGE / POOL_BROWSER_IMAGE lines to put in .env. A customer without the repository copies
# compose.yaml and .env.example, sets those two lines and runs `docker compose pull && docker compose up -d --no-build`
# (README "Install from prebuilt images").
set -euo pipefail

usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
tag="$(sed -n 's/^export const CONNECTOR_VERSION = "\(.*\)";/\1/p' "$here/../src/config.ts")"
tag="${tag:-local}"
push=""
browser=1

while [ $# -gt 0 ]; do
  case "$1" in
    --tag) tag="${2:?--tag needs a value}"; shift 2 ;;
    --push) push="${2:?--push needs a registry/prefix, e.g. registry.example.com/acme}"; shift 2 ;;
    --no-browser) browser=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 64 ;;
  esac
done

command -v docker >/dev/null || { echo "docker not found" >&2; exit 1; }
dockerfile="$root/providers/docker-compose/Dockerfile"
[ -f "$dockerfile" ] || { echo "Dockerfile not found under $root: run this from a repository checkout" >&2; exit 1; }

prefix=""
[ -n "$push" ] && prefix="${push%/}/"
pool_image="${prefix}sandbox-pool:${tag}"
browser_image="${prefix}sandbox-pool-browser:${tag}"

echo "==> building $pool_image" >&2
docker build -f "$dockerfile" -t "$pool_image" "$root" >&2
if [ "$browser" = 1 ]; then
  echo "==> building $browser_image (large: Playwright + Chromium)" >&2
  docker build -f "$dockerfile" --target browser -t "$browser_image" "$root" >&2
fi

if [ -n "$push" ]; then
  docker push "$pool_image" >&2
  if [ "$browser" = 1 ]; then docker push "$browser_image" >&2; fi
fi

echo
echo "# Put these in .env next to compose.yaml:"
echo "POOL_IMAGE=$pool_image"
if [ "$browser" = 1 ]; then echo "POOL_BROWSER_IMAGE=$browser_image"; else echo "# no browser image: remove the browser-image service (and its depends_on entry) from compose.yaml"; fi
