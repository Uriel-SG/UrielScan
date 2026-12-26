# Security Policy

## Supported versions

Security fixes go into the latest version on `main`.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use **Security → Report a vulnerability** on the GitHub repository. If that button is not available, open an issue that only asks for a private contact, without any technical detail.

Useful information: affected version, how the server is exposed (local, reverse proxy, tunnel), the role needed to exploit it, and steps to reproduce.

## Deployment notes

- Keep UrielScan bound to `127.0.0.1` and publish it through an HTTPS reverse proxy or tunnel. See the [Cloudflare Tunnel guide](docs/CLOUDFLARE_TUNNEL_GUIDE.md).
- `data/` holds the database, the encryption key (`.cloud_key`) and the session secret (`.session_secret`). Protect its backups like passwords.
- A remote probe key lets its holder read that probe's jobs and submit results for them. Rotate it if an installer file leaks.
- An `analyst` can start scans from the server's network position. Give that role only to people you would trust with that access.
