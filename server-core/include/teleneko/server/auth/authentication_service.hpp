#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "teleneko/server/storage/repository_interfaces.hpp"

namespace teleneko::server::auth {

struct AuthenticatedPrincipal {
  std::string principal_id;  // u_<uuidv7> or g_<uuidv7>
  std::string device_id;     // d_<uuidv7> (empty for guest)
  bool is_guest = false;
};

// Handles registered user login (Argon2id + RFC 6238 TOTP 2FA with replay protection),
// device enrollment/revocation, and policy-gated Track A guest leases.
class AuthenticationService {
 public:
  explicit AuthenticationService(storage::ITrackAStore& store);

  storage::StorageResult<AuthenticatedPrincipal> authenticate_user(
      std::string_view username,
      std::string_view password,
      std::string_view totp_code,
      std::string_view device_id,
      std::string_view device_name,
      const std::array<uint8_t, 32>& device_sign_pub,
      const std::array<uint8_t, 32>& device_dh_pub,
      int64_t now_ms);

  storage::StorageResult<storage::GuestLeaseRecord> issue_guest_lease(
      std::string_view display_name,
      const std::array<uint8_t, 32>& ephemeral_ed25519_pub,
      int64_t now_ms);

  storage::StorageStatus revoke_user_device(std::string_view user_id,
                                            std::string_view target_device_id,
                                            int64_t now_ms);

  // Generates single-use TOTP recovery codes, persists Argon2id hashes, and returns plaintext once.
  storage::StorageResult<std::vector<std::string>> provision_totp_recovery_codes(
      std::string_view user_id,
      size_t count = 8);

 private:
  storage::ITrackAStore& store_;
};

}  // namespace teleneko::server::auth
