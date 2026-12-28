# teleneko

A single-tenant, multi-user, dual-track encrypted chat system written in modern C++20.

## Architecture Overview

- **Track A (`c_<uuidv7>`)**: Persistent, policy-governed, auditable chat (direct, group, public channel, private room) with dual-key envelope encryption (group epoch key + offline Tenant Audit Public Key `TAK_pub`), admin recall tombstones (`messages_retained`), segmented Merkle checkpoints, and SHA-256 CAS media storage.
- **Track B (`s_<uuidv7>`)**: Strict 1-to-1, registered-users-only, device-bound, online-only, RAM-only encrypted chat with Double Ratchet and burn-after-read memory wiping. Zero database tables, zero disk persistence.

## Platform Targets

- **Server (`server-core`, `server-cli`)**: x86-64 Linux only.
- **Client (`client-core`, `client-tui`)**: x86-64 Windows and Linux.

## License

Licensed under the **AGPL-3.0-only**. See [LICENSE](LICENSE).
