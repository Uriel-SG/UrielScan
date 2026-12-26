# Changelog

## Unreleased

- UrielScan is now released under the MIT License.
- Linux servers: `sudo ./install.sh --service` does the whole setup (system packages, engines, user, systemd service, admin password), and updates an existing one after backing up its data.
- Linux service: Nmap can do SYN scans, UDP scans and OS detection without root. The permission goes to Nmap only, not to the other engines. The passive LAN listener can also use UDP 137.
- Responder Active Mode without root now stops with a clear error. In a scan it used to end as if no vulnerable host had been found.
- Security: a database created by an early release, where the factory password was never changed, is now recognised, so `admin` / `admin` is refused from the network there too.
- Linux: `./install.sh` works right after `git clone`, stops with a clear message when `python3-venv` is missing, repairs a half-made `.venv`, and says when some engines could not be installed.

## 1.1.0

A security and reliability review of the whole project. **Read "Before you update" first.**

### Before you update

- Back up `data/`, including the hidden `.cloud_key` and `.session_secret`. The database migration is one-way.
- Run `install.sh` / `install.bat` again: `cryptography` and `PyYAML` are new dependencies.
- The default `admin` / `admin` login works only from the server itself. Elsewhere, set a password with `python -m backend.manage set-password admin`.
- Everyone has to sign in again, and sessions now last 12 hours.
- Update the installed remote probes with a new installer. The Windows command removes the old probe first.
- Cloud audits need the customer's credentials: UrielScan no longer falls back to the server's own cloud identity.
- NVD matching uses exact product identifiers only. Components that cannot be checked are listed as such.

### Security

- Two-factor codes are rate limited and cannot be reused.
- Changing a password, role, or 2FA setting ends the user's other sessions. Password hashes are upgraded at the next login.
- API keys, webhook URLs, TOTP secrets, and proxy credentials are encrypted at rest (AES-256-GCM) and never sent back to the browser.
- Unreadable IDs are refused. Before, `DELETE /api/organizations/abc` acted on organization 1.
- The stored AI key cannot be redirected to a different server, and AI base URLs cannot point to internal addresses.
- Request sizes, uploaded archives, and pages read from scanned hosts are bounded.
- Scanned hosts can no longer redirect the scanner to other hosts, such as internal or cloud metadata addresses.
- Report titles are escaped; a Content-Security-Policy covers the interface and saved reports.
- Credentials for Active Directory tools stay off the command line, and captured passwords or hashes are not stored in findings.
- Engine downloads are checked against SHA-256 digests where the project publishes them.
- The probe refuses unsafe job options, and its installer no longer uses predictable temporary files.

### Fixed

- A failed or missing engine no longer looks like a clean result. Each scan records what ran, what did not, and why.
- One failing engine no longer discards the findings of the others.
- An invalid schedule could stop the server from starting. Cron weekdays were off by one day, and hourly schedules ran once a day.
- Starting Responder while it was already running froze the server.
- Scans left running by a restart, or by a probe that disappeared, are closed as failed.
- Stopping a remote scan now stops the probe.
- The demo data no longer overwrites settings or schedules scans against real domains.

### Added

- Comparison between scans, with triage decisions carried over to later scans.
- `analyst` and `viewer` roles, user management, and an audit log.
- Slack, Discord, Teams, and generic webhook notifications for new findings.
- JSON and SARIF 2.1.0 exports.
- `python -m backend.manage` for password and 2FA recovery from the terminal.
- Continuous integration, dependency updates, and a security policy.
