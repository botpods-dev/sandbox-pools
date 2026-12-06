#!/bin/sh
# pool-fs: tiny file/process helper the orchestrator runs inside a sandbox through `docker exec`.
# It runs as the requested user (default 1000:1000), so normal file permissions apply.
# Exit codes: 66 = not found, 75 = over the 64 KiB read cap, 2 = usage.
set -eu
op="${1:-}"
[ $# -gt 0 ] && shift

case "$op" in
  read)   # whole file, only if <= 64 KiB
    [ -f "$1" ] || exit 66
    size=$(stat -c %s -- "$1")
    [ "$size" -le 65536 ] || exit 75
    exec cat -- "$1"
    ;;
  cat)    # stream a file of any size
    [ -f "$1" ] || exit 66
    exec cat -- "$1"
    ;;
  write)  # write(path, base64)
    mkdir -p -- "$(dirname -- "$1")"
    printf '%s' "$2" | base64 -d > "$1"
    ;;
  list)
    [ -d "$1" ] || exit 66
    exec ls -1Ap -- "$1"
    ;;
  info)
    [ -e "$1" ] || exit 66
    exec stat -c %s -- "$1"
    ;;
  kill-env)  # kill-env NAME=VALUE SIGNAL: signal every visible process whose environment has that exact entry
    want="$1"
    sig="$2"
    for p in /proc/[0-9]*; do
      pid="${p#/proc/}"
      [ "$pid" = "$$" ] && continue
      env=$(tr '\0' '\n' < "$p/environ" 2>/dev/null) || continue
      if printf '%s\n' "$env" | grep -qxF -- "$want"; then
        id=$(printf '%s\n' "$env" | sed -n 's/^POOL_JOB_ID=//p' | head -n 1)
        if kill -"$sig" "$pid" 2>/dev/null; then echo "$id"; fi
      fi
    done
    ;;
  *)
    echo "usage: pool-fs read|cat|write|list|info|kill-env ..." >&2
    exit 2
    ;;
esac
