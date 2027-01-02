/**
 * @file linux_process_hardening.hpp
 * @brief Linux OS-level process hardening and memory locking helpers.
 *
 * Architectural role:
 *   Compiled into `teleneko_server_hardening` with zero external library dependencies
 *   and invoked at the earliest stage of daemon startup (`run_server_daemon_main`)
 *   before cryptographic keys, TOTP KEKs, or Track B RAM buffers are allocated.
 *   Enforces RAM-only zero-trace invariants for Track B secret sessions by
 *   disabling core dumps, blocking ptrace/`/proc/<pid>/mem` inspection, preventing
 *   privilege escalation via `PR_SET_NO_NEW_PRIVS`, and optionally locking sensitive
 *   memory regions against swap.
 *
 * Thread-safety:
 *   `apply_linux_process_hardening()` mutates process-wide kernel attributes and
 *   should be called once during single-threaded startup. `try_lock_memory_region()`
 *   and `unlock_memory_region()` wrap thread-safe POSIX syscalls (`mlock`/`munlock`).
 */
#pragma once

#include <cstddef>
#include <string>

namespace teleneko::server::hardening {

/**
 * @brief Diagnostic outcome of `apply_linux_process_hardening()`.
 */
struct ProcessHardeningResult {
  bool core_dump_disabled = false;  ///< True if `RLIMIT_CORE` was successfully set to `0`.
  bool dumpable_cleared = false;    ///< True if `prctl(PR_SET_DUMPABLE, 0)` succeeded.
  bool no_new_privs_enabled = false;///< True if `prctl(PR_SET_NO_NEW_PRIVS, 1)` succeeded.
  bool mlock_attempted = false;     ///< True if `mlockall()` was requested by the caller.
  bool mlock_succeeded = false;     ///< True if `mlockall(MCL_CURRENT | MCL_FUTURE)` succeeded.
  std::string diagnostic;           ///< Human-readable summary of applied protections or errno failures.
};

/**
 * @brief Enforces Linux process hardening for RAM-only Track B zero-trace posture.
 *
 * Applies the following kernel-level mitigations on Linux (no-op with diagnostic on
 * non-Linux platforms):
 * 1. Sets `RLIMIT_CORE = 0` to prevent core dumps from leaking ephemeral Track B keys/frames.
 * 2. Calls `prctl(PR_SET_DUMPABLE, 0)` to block unprivileged `ptrace` and `/proc/<pid>/mem` reads.
 * 3. Calls `prctl(PR_SET_NO_NEW_PRIVS, 1)` to permanently forbid setuid/capability privilege gain.
 * 4. Optionally attempts `mlockall(MCL_CURRENT | MCL_FUTURE)` when @p request_mlock is true.
 *
 * @security In production, callers must treat failure of `core_dump_disabled` or
 *           `dumpable_cleared` as fatal unless explicitly running in unhardened dev mode.
 *
 * @param request_mlock  When true, also attempts to lock all current and future process pages in RAM.
 * @return Detailed `ProcessHardeningResult` describing each step's outcome.
 */
ProcessHardeningResult apply_linux_process_hardening(bool request_mlock = false) noexcept;

/**
 * @brief Attempts to lock a specific sensitive memory region in RAM (non-swappable).
 *
 * Best-effort under unprivileged container `RLIMIT_MEMLOCK` limits.
 *
 * @param ptr  Start address of the sensitive memory buffer.
 * @param len  Length in bytes to lock.
 * @return `true` if the region was locked; `false` on `EPERM`/`ENOMEM` or unsupported platforms.
 */
bool try_lock_memory_region(const void* ptr, size_t len) noexcept;

/**
 * @brief Unlocks a previously locked memory region.
 *
 * @param ptr  Start address of the memory buffer.
 * @param len  Length in bytes to unlock.
 */
void unlock_memory_region(const void* ptr, size_t len) noexcept;

}  // namespace teleneko::server::hardening
