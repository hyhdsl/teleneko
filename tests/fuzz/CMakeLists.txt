# L2 libFuzzer harnesses covering all 8 untrusted parsing surfaces.
# Built only when -DTELENEKO_BUILD_FUZZERS=ON with Clang.

function(teleneko_add_fuzzer target_name source_file)
  add_executable(${target_name} ${source_file})
  target_link_libraries(${target_name}
    PRIVATE
      ${ARGN}
      teleneko_project_options
  )
  target_link_options(${target_name} PRIVATE -fsanitize=fuzzer,address,undefined)
  # Avoid Clang 14 ASan high-entropy ASLR shadow collision on Linux >= 6.6 kernels (LLVM #63010).
  if(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS "16.0")
    target_link_options(${target_name} PRIVATE -no-pie)
  endif()
endfunction()

# 1. BinaryFrameHeader wire header parser
teleneko_add_fuzzer(fuzz_binary_frame_header
  fuzz_binary_frame_header.cpp
  teleneko_shared
)

# 2. ControlPlaneHttpServer HTTP/1.1 head parser
if(TARGET teleneko_http_head_parser)
  teleneko_add_fuzzer(fuzz_control_plane_http
    fuzz_control_plane_http.cpp
    teleneko_http_head_parser
  )
endif()

# 3. TomlConfigParser
teleneko_add_fuzzer(fuzz_toml_config_parser
  fuzz_toml_config_parser.cpp
  teleneko_shared
)

# 4. EncryptedLocalVault (TKV1 envelope + plaintext TLV/EXT3 parser)
if(TARGET teleneko_client_core)
  teleneko_add_fuzzer(fuzz_encrypted_local_vault
    fuzz_encrypted_local_vault.cpp
    teleneko_client_core
  )
endif()

# 5. DualKeyEnvelope (v1 Single + v2 AnyOfN/AllOfN audit blobs)
teleneko_add_fuzzer(fuzz_dual_key_envelope
  fuzz_dual_key_envelope.cpp
  teleneko_shared
)

# 6. EpochKeyDistributor (device key bundle + TKS1 historical migration bundle)
teleneko_add_fuzzer(fuzz_epoch_key_distributor
  fuzz_epoch_key_distributor.cpp
  teleneko_shared
)

# 7. Protobuf wire entry points + MessageContentCodec
teleneko_add_fuzzer(fuzz_protobuf_entry_points
  fuzz_protobuf_entry_points.cpp
  teleneko_shared
  teleneko_proto
)

# 8. InMemoryMediaDecoder (PPM P6 + raw RGBA framing)
if(TARGET teleneko_client_core)
  teleneko_add_fuzzer(fuzz_in_memory_media_decoder
    fuzz_in_memory_media_decoder.cpp
    teleneko_client_core
  )
endif()

add_custom_target(teleneko_all_fuzzers
  DEPENDS
    fuzz_binary_frame_header
    fuzz_toml_config_parser
    fuzz_dual_key_envelope
    fuzz_epoch_key_distributor
    fuzz_protobuf_entry_points
    $<$<TARGET_EXISTS:fuzz_control_plane_http>:fuzz_control_plane_http>
    $<$<TARGET_EXISTS:fuzz_encrypted_local_vault>:fuzz_encrypted_local_vault>
    $<$<TARGET_EXISTS:fuzz_in_memory_media_decoder>:fuzz_in_memory_media_decoder>
)
