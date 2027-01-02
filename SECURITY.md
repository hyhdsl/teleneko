# Security Policy

## Supported Versions

Security fixes are applied to the `main` branch and included in subsequent releases.

| Version / Branch | Supported |
| :--- | :--- |
| `main` | Yes |
| Latest tagged release | Yes |
| Older snapshots / forks | No |

---

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, please report suspected vulnerabilities privately using **GitHub Security Advisories** (Private Vulnerability Reporting) on this repository:

1. Navigate to the repository's **Security** tab on GitHub and click **Report a vulnerability**.
2. Provide as much detail as possible:
   - Affected component (`shared`, `server-core`, `server-cli`, `client-core`, `client-tui`, `migrations`, or `deploy`).
   - Clear reproduction steps, minimal proof-of-concept, or affected code paths.
   - Potential security impact (e.g., track isolation bypass, cryptographic weakness, privilege escalation, memory safety bug, or audit log tampering).
   - Any suggested mitigation or patch (optional).

### Response Expectations

Because this is an open-source, community-maintained project:
- Initial acknowledgement is provided on a best-effort basis (typically within **7 days**).
- Validated vulnerabilities will be investigated, fixed on a private branch/advisory fork when appropriate, and released with coordinated disclosure credit if desired by the reporter.

---

## Security Architecture & Trust Boundaries

**teleneko** is designed around explicit, verifiable security boundaries:

- **Strict Dual-Track Isolation**: Track A (`c_*`) governed persistent chats and Track B (`s_*`) RAM-only secret chats are isolated at the identifier, wire protocol, routing, storage, and API layers.
- **Runtime-Blind Track A Storage**: The server does not possess Track A message decryption keys (`K_epoch` / `TAK_priv`) at runtime.
- **Standardized Cryptographic Libraries**: All cryptographic primitives are delegated to OpenSSL 3.x and libsodium (`X25519`, `Ed25519`, `XChaCha20-Poly1305`, `AES-256-GCM`, `Argon2id`, `SHA-256`, `HMAC-SHA256`, `TLS 1.3`).
- **Tamper-Evident Governance**: Canonical domain-separated signing, chained Merkle checkpoints, hash-chained `audit_logs`, client-side TOFU pinning, and optional external append-only audit anchoring.
- **Physically Separated Key Backups**: Database/CAS backups exclude private keys; server key material is exported and restored exclusively via authenticated encrypted key containers (`TKB1`).
- **Continuous Automated Verification**: Every change is gated by multi-compiler `-Werror` builds, memory/thread sanitizers (`ASan`/`UBSan`/`LSan`/`TSan`), `clang-tidy` static analysis, `libFuzzer` harnesses across untrusted protocol and parser surfaces, black-box TLS 1.3 verification, and always-on **Gitleaks** repository secret scanning ([.gitleaks.toml](.gitleaks.toml)).

### Production Hardening Guidance

Operators deploying **teleneko** should:
1. Enforce TLS 1.3 with properly managed certificates and keep control-plane HTTP endpoints bound to loopback or private mTLS networks.
2. Load database passwords and control tokens from protected `0600` secret files (`TELENEKO_*_FILE`, `--*-file`, or `systemd LoadCredential`) rather than command-line arguments.
3. Apply the least-privilege MySQL application role template in [deploy/sql/mysql_least_privilege_app_role.sql](deploy/sql/mysql_least_privilege_app_role.sql) so the online application cannot `UPDATE` or `DELETE` append-only audit/checkpoint/recall tables.
4. Configure an external append-only audit anchor target (`audit_anchor_file`) and store offline audit private keys (`TAK_priv`) and encrypted key backups (`TKB1`) strictly off-server.

---

## Out of Scope

The following scenarios are generally outside the threat model unless paired with a concrete software defect in **teleneko**:

- Compromised client operating systems, terminals, or endpoints with active malware/keyloggers.
- Compromise of a server host with root/DBA access when the operator has not enabled external audit anchoring or least-privilege database separation.
- Weak operator-chosen passphrases, leaked secret files, or misconfigured network/firewall policies.
- Automated scanner noise without a concrete, reproducible impact on this codebase.
