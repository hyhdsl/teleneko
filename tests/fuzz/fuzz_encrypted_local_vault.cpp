#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

#include "teleneko/client/storage/encrypted_local_vault.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using teleneko::client::storage::EncryptedLocalVault;

  if (size == 0U || size > 131072U) {
    return 0;
  }
  const std::span<const uint8_t> bytes(data, size);
  std::string err;

  // Mode 0: exercise plaintext TLV/EXT1/EXT2/EXT3 deserializer & Track B isolation checks directly.
  // Mode 1: exercise TKV1 header/magic/version/length rejection without triggering slow Argon2id
  //         on every random fuzz iteration (skip Argon2id only if valid TKV1 header + min size).
  if ((data[0] & 1U) == 0U) {
    const auto parsed = EncryptedLocalVault::deserialize_plaintext_bytes(bytes.subspan(1U), &err);
    if (parsed.has_value()) {
      // Structural Track B isolation invariant: no s_* chat ID may ever pass validation.
      for (const auto& c : parsed->track_a_chats) {
        if (c.chat_id.rfind("s_", 0) == 0) __builtin_trap();
      }
      for (const auto& d : parsed->chat_drafts) {
        if (d.chat_id.rfind("s_", 0) == 0) __builtin_trap();
      }
      for (const auto& h : parsed->historical_epoch_keys) {
        if (h.chat_id.rfind("s_", 0) == 0) __builtin_trap();
      }
      for (const auto& ck : parsed->pinned_merkle_checkpoints) {
        if (ck.chat_id.rfind("s_", 0) == 0) __builtin_trap();
      }
    }
  } else {
    const auto env = bytes.subspan(1U);
    const bool triggers_argon2 =
        env.size() >= EncryptedLocalVault::kHeaderBytes + 16U &&
        env[0] == 'T' && env[1] == 'K' && env[2] == 'V' && env[3] == '1' &&
        env[4] == EncryptedLocalVault::kFormatVersion;
    if (!triggers_argon2) {
      const auto opened = EncryptedLocalVault::open_bytes("fuzz-passphrase", env, &err);
      if (opened.has_value()) {
        __builtin_trap();
      }
    }
  }
  return 0;
}
