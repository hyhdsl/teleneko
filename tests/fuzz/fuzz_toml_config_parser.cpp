#include <cstddef>
#include <cstdint>
#include <string_view>

#include "teleneko/shared/config/toml_config_parser.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 65536U) {
    return 0;
  }
  const std::string_view input(reinterpret_cast<const char*>(data), size);
  const auto res = teleneko::shared::config::TomlConfigParser::parse_string(input);
  if (res.ok) {
    for (const auto& [k, _] : res.values) {
      (void)res.get_string(k);
      (void)res.get_int(k);
      (void)res.get_u16(k);
      (void)res.get_u32(k);
      (void)res.get_bool(k);
    }
  }
  return 0;
}
