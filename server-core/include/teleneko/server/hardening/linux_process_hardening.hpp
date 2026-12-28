#pragma once

#include <cstddef>
#include <string>

namespace teleneko::server::hardening {

struct ProcessHardeningResult {
  bool core_dump_disabled = false;
  bool dumpable_cleared = false;
  bool mlock_attempted = false;
  bool mlock_succeeded = false;
  std::string diagnostic;
};

// Enforces Linux process hardening for RAM-only Track B zero-trace posture:
//   1. Sets RLIMIT_CORE = 0 to prevent core dumps containing ephemeral secrets.
//   2. Calls prctl(PR_SET_DUMPABLE, 0) to block ptrace / /proc/<pid>/mem inspection.
//   3. Optionally attempts mlockall(MCL_CURRENT | MCL_FUTURE) when request_mlock=true.
// Returns detailed status; caller should treat core_dump_disabled/dumpable_cleared
// failure as fatal in production.
ProcessHardeningResult apply_linux_process_hardening(bool request_mlock = false) noexcept;

// Attempts to lock a specific sensitive memory region in RAM (non-swappable).
// Best-effort under unprivileged container limits; returns false if EPERM/ENOMEM.
bool try_lock_memory_region(const void* ptr, size_t len) noexcept;
void unlock_memory_region(const void* ptr, size_t len) noexcept;

}  // namespace teleneko::server::hardening
