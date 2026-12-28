#include "teleneko/server/hardening/linux_process_hardening.hpp"

#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>

#include <cerrno>
#include <cstring>

namespace teleneko::server::hardening {

ProcessHardeningResult apply_linux_process_hardening(bool request_mlock) noexcept {
  ProcessHardeningResult res;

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

  if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0) {
    res.dumpable_cleared = true;
  } else {
    res.diagnostic += "prctl(PR_SET_DUMPABLE=0) failed: ";
    res.diagnostic += std::strerror(errno);
    res.diagnostic += "; ";
  }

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
  if (ptr == nullptr || len == 0) {
    return false;
  }
  return mlock(ptr, len) == 0;
}

void unlock_memory_region(const void* ptr, size_t len) noexcept {
  if (ptr == nullptr || len == 0) {
    return;
  }
  (void)munlock(ptr, len);
}

}  // namespace teleneko::server::hardening
