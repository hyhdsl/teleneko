/**
 * @file linux_process_hardening.cpp
 * @brief Linux syscall implementation for core-dump disabling, `PR_SET_DUMPABLE=0`,
 *        `PR_SET_NO_NEW_PRIVS=1`, and best-effort `mlock`/`mlockall`.
 *
 * All functions are `noexcept` and accumulate human-readable `errno` diagnostics
 * without throwing so daemon startup can decide whether to fail closed or continue
 * in unhardened development mode.
 */
#include "teleneko/server/hardening/linux_process_hardening.hpp"

#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>

#include <cerrno>
#include <cstring>

namespace teleneko::server::hardening {

ProcessHardeningResult apply_linux_process_hardening(bool request_mlock) noexcept {
  ProcessHardeningResult res;

  // 1. Zero out RLIMIT_CORE so kernel crash dumps never flush RAM-only Track B keys to disk.
  struct rlimit zero_core{};
  zero_core.rlim_cur = 0;
  zero_core.rlim_max = 0;
  if (setrlimit(RLIMIT_CORE, &zero_core) == 0) {
    res.core_dump_disabled = true;
  } else {
    res.diagnostic += "setrlimit(RLIMIT_CORE=0) failed: ";
    res.diagnostic += std::strerror(errno);
    res.diagnostic += "; ";
  }

  // 2. Clear PR_SET_DUMPABLE to block unprivileged ptrace attach and /proc/<pid>/mem reads.
  if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0) {
    res.dumpable_cleared = true;
  } else {
    res.diagnostic += "prctl(PR_SET_DUMPABLE=0) failed: ";
    res.diagnostic += std::strerror(errno);
    res.diagnostic += "; ";
  }

  // 3. Enforce PR_SET_NO_NEW_PRIVS so neither this process nor any child can ever gain privileges
  //    via setuid/setgid binaries or filesystem capabilities.
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0) {
    res.no_new_privs_enabled = true;
  } else {
    res.diagnostic += "prctl(PR_SET_NO_NEW_PRIVS=1) failed: ";
    res.diagnostic += std::strerror(errno);
    res.diagnostic += "; ";
  }

  // 4. Best-effort mlockall() to pin current and future memory pages in RAM (prevent swap-out).
  if (request_mlock) {
    res.mlock_attempted = true;
    if (mlockall(MCL_CURRENT | MCL_FUTURE) == 0) {
      res.mlock_succeeded = true;
    } else {
      res.diagnostic += "mlockall skipped/denied (non-fatal in unprivileged container): ";
      res.diagnostic += std::strerror(errno);
    }
  }

  return res;
}

bool try_lock_memory_region(const void* ptr, size_t len) noexcept {
  // Guard against null or zero-length ranges before invoking the kernel syscall.
  if (ptr == nullptr || len == 0) {
    return false;
  }
  // Pin the virtual memory pages backing `[ptr, ptr + len)` in physical RAM.
  return mlock(ptr, len) == 0;
}

void unlock_memory_region(const void* ptr, size_t len) noexcept {
  if (ptr == nullptr || len == 0) {
    return;
  }
  // Best-effort unlock; callers must already have securely zeroized the buffer first.
  (void)munlock(ptr, len);
}

}  // namespace teleneko::server::hardening
