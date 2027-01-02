# ==============================================================================
# server-core/CMakeLists.txt
#
# Architectural target topology for the Teleneko server daemon (`teleneko-server`).
# Targets are deliberately split into static libraries to enforce compile-time
# and link-time isolation boundaries between Track A (durable, audited, DB-backed)
# and Track B (ephemeral, RAM-only, zero-persistence):
#   1. `teleneko_server_hardening` : Linux process-level hardening primitives.
#   1b.`teleneko_server_runtime`   : TOML config loader and Track-B-redacting logger.
#   2. `teleneko_server_track_b`   : RAM-only Track B frame forwarder (MUST NEVER
#                                    link SQLite, MariaDB/MySQL, or CAS storage).
#   3. `teleneko_server_storage`   : Track A SQLite/MySQL stores, CAS, retention.
#   4. `teleneko_server_track_a`   : Track A domain services, auth, offline audit.
#   4b.`teleneko_http_head_parser` : Pure stateless HTTP/1.1 head parser (no Asio,
#                                    enabling fast LibFuzzer harnesses).
#   5. `teleneko_server_api`       : Control-plane HTTP Review API & MCP adapter
#                                    (MUST NEVER link `teleneko_server_track_b`).
#   6. `teleneko_server_network`   : TLS 1.3 binary gateway & isolation router
#                                    (the sole component bridging Track A & Track B).
# ==============================================================================

# Server hardening relies on Linux prctl/rlimit APIs and deployment targets x86-64 Linux.
if(NOT UNIX OR APPLE)
  message(FATAL_ERROR "server-core is supported on x86-64 Linux only.")
endif()

# External system/package dependencies for storage, JSON, structured logging, and CLI flags.
find_package(SQLite3 REQUIRED)
find_package(nlohmann_json REQUIRED)
find_package(spdlog REQUIRED)
find_package(CLI11 REQUIRED)
pkg_check_modules(MARIADB REQUIRED IMPORTED_TARGET libmariadb)

# 1. Process hardening (Linux RLIMIT_CORE=0 / PR_SET_DUMPABLE=0 / PR_SET_NO_NEW_PRIVS)
# Kept dependency-free so it can run at the very start of daemon initialization
# before any sensitive keys or Track B buffers are allocated.
add_library(teleneko_server_hardening STATIC
  src/hardening/linux_process_hardening.cpp
)
target_include_directories(teleneko_server_hardening PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_link_libraries(teleneko_server_hardening
  PRIVATE
    teleneko_project_options
)

# 1b. Runtime configuration (TOML) & structured JSONL logging (with Track B redaction)
# Provides `*_FILE` secret loading and structured JSONL emission with mandatory
# redaction of Track B payloads/metadata before writing to log sinks.
add_library(teleneko_server_runtime STATIC
  src/logging/structured_jsonl_logger.cpp
  src/config/server_toml_config.cpp
)
target_include_directories(teleneko_server_runtime PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_link_libraries(teleneko_server_runtime
  PUBLIC
    teleneko_shared
    nlohmann_json::nlohmann_json
    spdlog::spdlog
    pthread
  PRIVATE
    teleneko_project_options
)

# 2. Track B RAM-only forwarder (compile/link-time isolated from SQLite/MySQL/CAS)
# Security invariant: this target intentionally links ONLY `teleneko_shared`,
# `spdlog`, and `pthread` so Track B code cannot accidentally reference database
# drivers, persistence stores, or CAS media storage at link time.
add_library(teleneko_server_track_b STATIC
  src/track_b/ram_only_frame_forwarder.cpp
)
target_include_directories(teleneko_server_track_b PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_link_libraries(teleneko_server_track_b
  PUBLIC
    teleneko_shared
    spdlog::spdlog
    pthread
  PRIVATE
    teleneko_project_options
)

# 3. Track A storage, retention policy, and CAS media persistence
# Houses SQLite (WAL) and MySQL/MariaDB repository backends, L1/L2 retention
# clamping, and content-addressed encrypted media blob storage.
add_library(teleneko_server_storage STATIC
  src/policy/retention_policy_engine.cpp
  src/storage/sqlite/sqlite_track_a_store.cpp
  src/storage/mysql/mysql_track_a_store.cpp
  src/track_a/cas_media_storage.cpp
)
target_include_directories(teleneko_server_storage PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_link_libraries(teleneko_server_storage
  PUBLIC
    teleneko_shared
    SQLite::SQLite3
    PkgConfig::MARIADB
    nlohmann_json::nlohmann_json
    spdlog::spdlog
    pthread
  PRIVATE
    teleneko_project_options
)

# 4. Track A domain services, authentication, and offline audit decryption
# Depends transitively on `teleneko_server_storage` (Track A only) and never on Track B.
add_library(teleneko_server_track_a STATIC
  src/track_a/track_a_messaging_service.cpp
  src/track_a/track_a_membership_policy_service.cpp
  src/track_a/track_a_audit_checkpoint_service.cpp
  src/track_a/maintenance_runner.cpp
  src/auth/authentication_service.cpp
  src/audit/offline_audit_decryptor.cpp
)
target_include_directories(teleneko_server_track_a PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_link_libraries(teleneko_server_track_a
  PUBLIC
    teleneko_server_storage
  PRIVATE
    teleneko_project_options
)

# 4b. Stateless HTTP/1.1 request-head parser (zero Asio/coroutine dependency for fast fuzzing)
# Split out from `teleneko_server_api` so fuzz targets can exercise header parsing
# without pulling in networking, OpenSSL, or storage dependencies.
add_library(teleneko_http_head_parser STATIC
  src/api/control_plane_http_parser.cpp
)
target_include_directories(teleneko_http_head_parser PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_link_libraries(teleneko_http_head_parser
  PRIVATE
    teleneko_project_options
)

# 5. Control-plane HTTP Review API & MCP adapter (compile/link-time isolated from Track B)
# Security invariant: links `teleneko_server_track_a` only; Track B cannot be
# queried, inspected, or leaked through Review HTTP endpoints, MCP tools, or `/metrics`.
add_library(teleneko_server_api STATIC
  src/api/review_http_api.cpp
  src/api/mcp_server_adapter.cpp
  src/api/control_plane_http_server.cpp
)
target_include_directories(teleneko_server_api PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
# Standalone Asio without Boost and with deprecated APIs disabled.
target_compile_definitions(teleneko_server_api PUBLIC
  ASIO_STANDALONE
  ASIO_NO_DEPRECATED
)
target_link_libraries(teleneko_server_api
  PUBLIC
    teleneko_http_head_parser
    teleneko_server_track_a
    OpenSSL::SSL
    OpenSSL::Crypto
  PRIVATE
    teleneko_project_options
)

# 6. Network gateway & track isolation router (bridges Track A and Track B over TLS 1.3)
# Sole component linking both `teleneko_server_track_a` and `teleneko_server_track_b`,
# dispatching each framed connection strictly by Track ID at the routing boundary.
add_library(teleneko_server_network STATIC
  src/network/auth_rate_limiter.cpp
  src/network/track_isolation_router.cpp
  src/network/track_a_frame_dispatch.cpp
  src/network/tls_frame_gateway.cpp
)
target_include_directories(teleneko_server_network PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
# Standalone Asio without Boost and with deprecated APIs disabled.
target_compile_definitions(teleneko_server_network PUBLIC
  ASIO_STANDALONE
  ASIO_NO_DEPRECATED
)
target_link_libraries(teleneko_server_network
  PUBLIC
    teleneko_server_track_a
    teleneko_server_track_b
    teleneko_server_hardening
    OpenSSL::SSL
    OpenSSL::Crypto
  PRIVATE
    teleneko_project_options
)

# Aggregate interface target for daemon & integration tests.
# Bundles all server-core static libraries for final executable linking while
# preserving per-target isolation boundaries during library compilation.
add_library(teleneko_server_core INTERFACE)
target_link_libraries(teleneko_server_core
  INTERFACE
    teleneko_server_hardening
    teleneko_server_runtime
    teleneko_server_storage
    teleneko_server_track_a
    teleneko_server_track_b
    teleneko_server_api
    teleneko_server_network
)

# Primary production server daemon binary.
add_executable(teleneko-server
  src/server_daemon_main.cpp
)

target_link_libraries(teleneko-server
  PRIVATE
    teleneko_server_core
    CLI11::CLI11
    teleneko_project_options
)
