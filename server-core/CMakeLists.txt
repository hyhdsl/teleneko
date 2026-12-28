if(NOT UNIX OR APPLE)
  message(FATAL_ERROR "server-core is supported on x86-64 Linux only.")
endif()

find_package(SQLite3 REQUIRED)
find_package(nlohmann_json REQUIRED)
find_package(spdlog REQUIRED)
find_package(CLI11 REQUIRED)
pkg_check_modules(MARIADB REQUIRED IMPORTED_TARGET libmariadb)

add_library(teleneko_server_core STATIC
  src/hardening/linux_process_hardening.cpp
  src/policy/retention_policy_engine.cpp
  src/storage/sqlite/sqlite_track_a_store.cpp
  src/storage/mysql/mysql_track_a_store.cpp
  src/track_a/cas_media_storage.cpp
  src/track_a/track_a_chat_service.cpp
  src/track_b/ram_only_frame_forwarder.cpp
  src/auth/authentication_service.cpp
  src/network/track_isolation_router.cpp
  src/network/tls_frame_gateway.cpp
  src/api/review_http_api.cpp
  src/api/mcp_server_adapter.cpp
  src/api/control_plane_http_server.cpp
  src/audit/offline_audit_decryptor.cpp
)

target_include_directories(teleneko_server_core PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

target_compile_definitions(teleneko_server_core PUBLIC
  ASIO_STANDALONE
  ASIO_NO_DEPRECATED
)

target_link_libraries(teleneko_server_core
  PUBLIC
    teleneko_shared
    OpenSSL::SSL
    OpenSSL::Crypto
    SQLite::SQLite3
    PkgConfig::MARIADB
    nlohmann_json::nlohmann_json
    spdlog::spdlog
    pthread
  PRIVATE
    teleneko_project_options
)

add_executable(teleneko-server
  src/server_daemon_main.cpp
)

target_link_libraries(teleneko-server
  PRIVATE
    teleneko_server_core
    CLI11::CLI11
    teleneko_project_options
)
