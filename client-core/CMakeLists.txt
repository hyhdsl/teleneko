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

target_include_directories(teleneko_client_core PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

target_compile_definitions(teleneko_client_core PUBLIC
  ASIO_STANDALONE
  ASIO_NO_DEPRECATED
)

target_link_libraries(teleneko_client_core
  PUBLIC
    teleneko_shared
    OpenSSL::SSL
    OpenSSL::Crypto
  PRIVATE
    teleneko_project_options
)

if(WIN32)
  target_link_libraries(teleneko_client_core PUBLIC ws2_32 crypt32)
else()
  target_link_libraries(teleneko_client_core PUBLIC pthread)
endif()
