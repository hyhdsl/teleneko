#pragma once

#include <optional>

#include "teleneko/server/storage/repository_interfaces.hpp"
#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::server::audit {

// Offline decryption routine for Track A RetainedMessageRecord using the offline
// Tenant Audit Private Key (TAK_priv). Never invoked with a live key on runtime servers.
std::optional<shared::crypto::SecureByteBuffer> decrypt_retained_message_offline(
    const storage::RetainedMessageRecord& retained,
    const shared::crypto::SecureByteBuffer& tak_x25519_secret_key);

}  // namespace teleneko::server::audit
