# Disclaimer

> [!WARNING]
> **PLEASE READ CAREFULLY BEFORE BUILDING, DEPLOYING, OR USING THIS SOFTWARE.**

## 1. No Warranty ("AS IS")

**teleneko** is free and open-source software licensed under the **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)**. To the maximum extent permitted by applicable law, this software and its accompanying documentation are provided **"AS IS"** and **"AS AVAILABLE"**, without warranty of any kind, express or implied, including but not limited to implied warranties of merchantability, fitness for a particular purpose, non-infringement, data durability, or cryptographic and security suitability.

## 2. Cryptographic & Security Audit Notice

- This software has **not** undergone an independent third-party cryptographic review, penetration test, or formal security audit.
- As disclosed in [AI_DISCLOSURE.md](AI_DISCLOSURE.md), **teleneko** is primarily authored and maintained by AI coding agents with minimal human intervention. AI-authored systems can contain subtle logic, concurrency, protocol, or memory-safety flaws even when covered by automated test suites and sanitizers.
- **Do not deploy this software in high-risk, safety-critical, life-critical, or legally regulated production environments** without first performing an independent human code review, threat model evaluation, and security audit appropriate to your risk profile.

## 3. Operator & User Responsibility

Anyone who downloads, compiles, modifies, deploys, hosts, or uses **teleneko** assumes full and sole responsibility for:

- **Key Custody & Backups**: Properly generating, protecting, rotating, and backing up TLS certificates, database credentials, offline audit keys (`TAK_priv`), TOTP key-encryption keys, and encrypted key backup containers (`TKB1`). Lost keys or passphrases may permanently prevent decryption or recovery of stored data.
- **Infrastructure & Operational Hardening**: Securing host operating systems, network boundaries, firewalls, database permissions, secret files, and external append-only audit anchors.
- **Governance & Transparency**: Informing users of their deployment's data retention policies, administrative recall rules, and Track A auditability settings.
- **Legal & Regulatory Compliance**: Ensuring that deployment and use of this software comply with all applicable local, national, and international laws, privacy and data-protection regulations, workplace monitoring rules, and cryptographic import/export/use restrictions.

## 4. Limitation of Liability

In no event shall the authors, maintainers, or copyright holders of **teleneko** be liable for any direct, indirect, incidental, special, exemplary, or consequential damages (including but not limited to loss of data, loss of confidentiality, unauthorized disclosure, service interruption, legal liability, or business losses) arising in any way out of the use, misuse, or inability to use this software, even if advised of the possibility of such damages.

## 5. Non-Endorsement & Third-Party Dependencies

References to third-party protocols, standards, databases, or cryptographic libraries (such as OpenSSL, libsodium, SQLite, MySQL, GnuPG, or Model Context Protocol) do not imply endorsement by or affiliation with their respective authors or organizations. Each third-party dependency remains governed by its own license and security advisories.
