# =============================================================================
# teleneko_shared — Shared Cryptography, Wire Protocol, Identity & Config Library
# =============================================================================
# Static library consumed by server-core, client-core, and all test/fuzz suites.
#
# Architectural invariants:
# - Zero-JSON invariant: teleneko_shared deliberately does NOT link any JSON
#   library; all wire serialization uses Protobuf (teleneko_proto) and
#   deterministic binary canonical encoding (canonical_serializer).
# - Cryptographic isolation: combines OpenSSL (AES-256-GCM, SHA-256, HKDF,
#   HMAC-SHA1/TOTP) and libsodium (XChaCha20-Poly1305, Ed25519, X25519,
#   Argon2id, sodium_memzero) behind RAII secure-buffer wrappers.
# - Header-only components (e.g., frame_track_and_type.hpp,
#   protocol_error_code.hpp, rbac_permission_mask.hpp) are exposed via the
#   PUBLIC include directory below.
add_library(teleneko_shared STATIC
  # Minimal strict TOML configuration reader (no third-party TOML/JSON deps)
  src/config/toml_config_parser.cpp
  # Prefixed UUIDv7 entity identifier generator and validator (u_/d_/g_/c_/m_/r_/k_/s_)
  src/identity/prefixed_uuidv7.cpp
  # Fixed 24-byte big-endian binary frame header codec, canonical binary
  # signing serializer, and canonical MessageContentPayload E2EE codec
  src/protocol/binary_frame_header.cpp
  src/protocol/canonical_serializer.cpp
  src/protocol/message_content_codec.cpp
  # Track A Content-Addressed Storage (CAS) SHA-256 shard path validator
  src/media/media_sha256_path.cpp
  # Cryptographic primitives, envelopes, key exchange, Merkle log, TOTP & OpenPGP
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

# Expose public headers under teleneko/shared/<subsystem>/...
target_include_directories(teleneko_shared PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

# Link dependencies:
# - PUBLIC teleneko_proto: generated Protobuf wire/content message types
# - PUBLIC OpenSSL::Crypto: AES-256-GCM, SHA-256/512, HKDF, HMAC, OPENSSL_cleanse
# - PUBLIC PkgConfig::SODIUM: XChaCha20-Poly1305, Ed25519, X25519, sodium_memzero
# - PRIVATE teleneko_project_options: strict compiler warning/sanitization flags
target_link_libraries(teleneko_shared
  PUBLIC
    teleneko_proto
    OpenSSL::Crypto
    PkgConfig::SODIUM
  PRIVATE
    teleneko_project_options
)
