#include <cstddef>
#include <cstdint>
#include <span>

#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/epoch_key_distributor.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"

namespace {

struct StaticEpochFixture {
  teleneko::shared::crypto::X25519KeyPair dh;
  teleneko::shared::crypto::Ed25519KeyPair sign;

  StaticEpochFixture()
      : dh(teleneko::shared::crypto::X25519KeyPair::generate()),
        sign(teleneko::shared::crypto::Ed25519KeyPair::generate()) {}
};

const StaticEpochFixture& fixture() {
  static const StaticEpochFixture f;
  return f;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using teleneko::shared::crypto::EpochKeyDistributor;

  if (size > 65536U) {
    return 0;
  }
  const std::span<const uint8_t> bytes(data, size);
  const auto& fx = fixture();

  const auto decoded = EpochKeyDistributor::decode_device_key_bundle(bytes);
  if (decoded.has_value()) {
    const auto reencoded = EpochKeyDistributor::encode_device_key_bundle(*decoded);
    const auto decoded2 = EpochKeyDistributor::decode_device_key_bundle(reencoded);
    if (!decoded2.has_value() || decoded2->size() != decoded->size()) {
      __builtin_trap();
    }
  }

  (void)EpochKeyDistributor::open_for_device(
      "c_01950000-0000-7000-8000-000000000001",
      1,
      "d_01950000-0000-7000-8000-000000000002",
      bytes,
      fx.dh.secret_key);

  (void)EpochKeyDistributor::open_historical_keys_for_device(
      "u_01950000-0000-7000-8000-000000000003",
      "d_01950000-0000-7000-8000-000000000002",
      fx.dh.secret_key,
      fx.sign.public_key,
      bytes);
  return 0;
}
