# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Use **GitHub private vulnerability reporting on this
repository** (Security tab, "Report a vulnerability"). If you cannot use it, email
[security@botpods.app](mailto:security@botpods.app).

Include what you found, the version or commit, how to reproduce it, and the impact you expect. We will acknowledge the
report, keep you informed while we investigate, and credit you in the fix if you wish.

## Scope

In scope: the code in this repository, including the egress proxy and secret swap, enrollment and identity handling,
the tunnel client, container hardening in the Compose provider, and the images built from it.

Out of scope: vulnerabilities in Docker, gVisor, Chromium or other third-party software (report those upstream), and
problems that require an attacker to already control the pool host. The trust model for pool operators is described in
[docs/security.md](docs/security.md).

## Supported versions

Only the latest released version receives fixes.
