add_library(teleneko_shared STATIC
  src/config/toml_config_parser.cpp
  src/identity/prefixed_uuidv7.cpp
  src/protocol/binary_frame_header.cpp
  src/protocol/canonical_serializer.cpp
  src/protocol/message_content_codec.cpp
  src/media/media_sha256_path.cpp
  src/crypto/secure_byte_buffer.cpp
  src/crypto/aead_cipher.cpp
  src/crypto/ed25519_signature.cpp
  src/crypto/x25519_key_exchange.cpp
  src/crypto/audit_subkey_deriver.cpp
  src/crypto/epoch_key_distributor.cpp
  src/crypto/dual_key_envelope.cpp
  src/crypto/merkle_hash_tree.cpp
  src/crypto/totp_authenticator.cpp
  src/crypto/gpg_detached_signer.cpp
  src/crypto/encrypted_announcement.cpp
  src/crypto/checkpoint_key_rotation.cpp
)

target_include_directories(teleneko_shared PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

target_link_libraries(teleneko_shared
  PUBLIC
    teleneko_proto
    OpenSSL::Crypto
    PkgConfig::SODIUM
  PRIVATE
    teleneko_project_options
)
