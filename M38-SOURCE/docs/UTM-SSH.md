# Managed SSH administration

Aegis manages its SSH server through the same typed policy, supervised service
transaction and connectivity confirmation used for other operational services.
The server starts disabled. The implementation is in `src/ssh.rs`,
`src/ssh_scope.rs` and the operational-service lifecycle in `src/advanced.rs`.
Source validation, an installed executable and a running listener are different
observations; executed native login and persistence results belong in
[the qualification record](VALIDATION-0.6.md).

## Configure and confirm

Open **Operational services → SSH management → Configure SSH**. Paste public
keys, one per line, or import an additional public-key file. Choose the desired
authentication and session limits, enable the service, and apply the change.
Review connectivity in the Network workspace and confirm the pending change.
An unconfirmed change rolls back through the existing network transaction.

The authenticated API uses `GET /api/ssh` for read-only observation and
`PUT /api/ssh` for configuration. The privileged control protocol exposes only
the corresponding closed `ssh` and `set_ssh` operations. A request contains the
current policy revision, an enabled flag and the typed configuration:

```json
{
  "expected_revision": 12,
  "enabled": false,
  "config": {
    "authorized_keys": [],
    "password_authentication": false,
    "login_grace_seconds": 30,
    "max_auth_tries": 3,
    "max_sessions": 4,
    "max_startups": 10,
    "client_alive_interval_seconds": 60,
    "client_alive_count_max": 3
  }
}
```

Use the current revision returned by Aegis; the number above is illustrative.
Enabling SSH requires at least one accepted public key or explicitly enabled
password authentication. Changes retain optimistic revision checking and are
rejected while another policy or network transaction awaits confirmation. The
generic live firewall-policy endpoint cannot bypass the service transaction.

Older persisted policies may contain `ssh_enabled: true` without a `ssh`
configuration. That historical field admitted port 22 but did not own an SSH
server. The compatibility migration disables only this legacy admission flag;
it does not invent authentication or start a newly installed server. Controller
startup preserves the original private JSON by digest, advances the policy
revision and records `legacy_ssh_flag_disabled` in the audit log. An authenticated
backup import reports the same conversion. A present but invalid typed SSH
configuration still fails validation; ordinary API requests do not invoke this
migration.

## Authentication and session controls

| Control | Accepted range or behavior | Default |
| --- | --- | --- |
| Authorized public keys | Up to 32 unique keys, 64 KiB combined, 8,192 bytes per line, bounded ASCII comments | None |
| Key algorithms | Ed25519; RSA with 3,072–8,192-bit modulus and RSA-SHA2 authentication; ECDSA P-256/P-384/P-521 | Explicit uploaded keys |
| Password authentication | Shared administrator password, only after rotation and native credential synchronization | Disabled |
| Login deadline | 10–120 seconds | 30 seconds |
| Authentication attempts | 1–10 per connection | 3 |
| Sessions | 1–32 per connection | 4 |
| Unauthenticated connections | 1–100 | 10 |
| Client-alive interval | 10–600 seconds | 60 seconds |
| Missed client-alive checks | 1–10 | 3 |

Public-key parsing checks the declared algorithm, canonical base64 and bounded
SSH wire fields. Duplicates, private keys, certificate keys and per-key options
such as `command=` are rejected. Live preflight also checks every configured
fingerprint with the packaged OpenSSH key utility and checks the generated
server configuration before replacing the active service.

The login username is `admin`. This is the appliance's existing UID 0
administrator, with the same authority as its local console. The root username
is denied and its password remains locked. OpenSSH's UID-based root check must
permit the authorized `admin` account; the generated configuration therefore
uses an explicit `AllowUsers admin` and `DenyUsers root` boundary. This does not
add separate operator roles or MFA.

Agent forwarding, TCP and Unix-socket forwarding, gateway forwarding, tunnels,
X11 forwarding, host-based authentication, keyboard-interactive authentication,
user startup files and user environment injection are disabled. Native shell
and internal SFTP access retain administrator authority. No caller-supplied
daemon directives, executable paths or command hooks enter the server plan.

## Management network and service ownership

The server listens on port 22 at explicit addresses on the configured
management interfaces. It does not generate wildcard listeners. The existing
management source networks and protected-management firewall rules govern
access, including the established Geo and autonomous-containment exceptions.
Management-interface and address changes participate in service generation
selection so the listener cannot silently retain an old network binding.

Readiness checks correlate port 22 listener socket inodes with the exact owned
server process. A different process occupying the port cannot satisfy readiness.
Process receipts include executable, start time, boot, network namespace and
generation identity. The immutable image supplies OpenSSH and its private
separation account; the stock distribution startup script is disabled so Aegis
owns activation.

SSH sessions can create a separate POSIX session from the original server.
The service therefore uses a root-private cgroup-v2 scope with a durable,
nonce-bound inode receipt recorded before child admission. Its PIDs limit is
512, and nested scopes are disabled. Disable, rollback and owned-service
recovery withdraw the recorded scope, including detached descendants, instead
of assuming the listener's process group includes every session. A scope from
another boot or network namespace, a substituted inode or an unrecorded
occupied scope is not adopted.

## Persistent server identity and observation

The first live activation creates a local Ed25519 host identity from operating
system entropy. Its authoritative private/public pair lives in the controller
configuration bank under `ssh-authority`. A private native copy is hydrated
outside that bank before activation. The pair is validated together and is
included in encrypted configuration backup; process and cgroup ownership
receipts are never restored from another appliance.

`GET /api/ssh` returns the enabled state, configured limits, concrete listeners,
observed service state, password readiness, public server key and SHA-256
fingerprint when available. It does not return private host material. A lab
preview does not start host SSH, create a native server identity or report a
native listener as running. To pin the server in a client, obtain and verify its
public identity through the trusted management connection or console before
the first SSH login.

Disk-only reboot, confirmed configuration persistence, server-identity
continuity and actual authenticated login are separate installation assertions.
Their receipt must name the exact controller and appliance image tested.
