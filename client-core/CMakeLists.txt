# Core static library encapsulating the headless teleneko client stack:
# configuration, Track A/B cryptography, Merkle verification, RAM-only media
# decoding, SOCKS5/HTTP CONNECT tunneling, TLS 1.3 transport, encrypted local
# vault + search index, async duplex session bus, and the high-level app engine.
add_library(teleneko_client_core STATIC
  src/config/client_runtime_config.cpp
  src/crypto/track_a_epoch_state.cpp
  src/crypto/track_b_double_ratchet.cpp
  src/state/merkle_checkpoint_verifier.cpp
  src/media/in_memory_media_decoder.cpp
  src/network/proxy_tunnel_dialer.cpp
  src/network/tls_binary_client.cpp
  src/storage/encrypted_local_vault.cpp
  src/storage/local_message_search_index.cpp
  src/session/async_client_session.cpp
  src/session/client_app_engine.cpp
  src/session/client_app_engine_extensions.cpp
)

# Export public client headers under client-core/include to frontends (e.g., client-tui)
# and unit/integration test targets.
target_include_directories(teleneko_client_core PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

# Enforce standalone Asio (without Boost) and disallow deprecated Asio APIs so all
# downstream consumers compile with the exact same ABI and header configuration.
target_compile_definitions(teleneko_client_core PUBLIC
  ASIO_STANDALONE
  ASIO_NO_DEPRECATED
)

# Link shared protocol/crypto primitives and OpenSSL publicly (headers expose SSL/Asio
# types), while keeping strict warning/hardening flags private to this target.
target_link_libraries(teleneko_client_core
  PUBLIC
    teleneko_shared
    OpenSSL::SSL
    OpenSSL::Crypto
  PRIVATE
    teleneko_project_options
)

# Platform-specific system libraries for cross-platform Windows/POSIX builds:
# - Windows: Winsock2 (ws2_32) for Asio TCP sockets and CryptoAPI (crypt32) for
#   OpenSSL certificate/OS entropy integration.
# - POSIX/Linux: POSIX threads (pthread) for Asio I/O workers and mutex synchronization.
if(WIN32)
  target_link_libraries(teleneko_client_core PUBLIC ws2_32 crypt32)
else()
  target_link_libraries(teleneko_client_core PUBLIC pthread)
endif()
