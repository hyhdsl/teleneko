#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

#include "teleneko/shared/protocol/binary_frame_header.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using teleneko::shared::protocol::BinaryFrameHeader;
  using teleneko::shared::protocol::ProtocolErrorCode;

  if (size < BinaryFrameHeader::kEncodedSize) {
    return 0;
  }
  std::array<uint8_t, BinaryFrameHeader::kEncodedSize> raw{};
  std::memcpy(raw.data(), data, raw.size());

  BinaryFrameHeader decoded;
  const auto rc = BinaryFrameHeader::decode(raw, decoded);
  if (rc == ProtocolErrorCode::Ok) {
    const auto reencoded = decoded.encode();
    BinaryFrameHeader roundtrip;
    const auto rc2 = BinaryFrameHeader::decode(reencoded, roundtrip);
    if (rc2 != ProtocolErrorCode::Ok || reencoded != raw) {
      __builtin_trap();
    }
  }
  return 0;
}
