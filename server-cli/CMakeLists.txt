# ==============================================================================
# server-cli/CMakeLists.txt
#
# Builds the `teleneko` server operations and offline audit CLI binary together
# with its reusable static library (`teleneko_server_cli_lib`). Separating the
# implementation into a static library allows server-side unit and integration
# tests to invoke `run_cli_argv()` and individual command handlers directly
# in-process without spawning subprocesses.
# ==============================================================================

# Hardening hooks (`PR_SET_DUMPABLE`, `RLIMIT_CORE`), POSIX `0600` file
# creation (`open`/`fchmod`/`fsync`), and TTY checks (`isatty`) target x86-64
# Linux exclusively.
if(NOT UNIX OR APPLE)
  message(FATAL_ERROR "server-cli is supported on x86-64 Linux only.")
endif()

# CLI11 provides subcommand routing, flag validation, and help generation for
# both one-shot invocations and the interactive REPL dispatcher.
find_package(CLI11 REQUIRED)

# Core CLI implementation library (all subcommand handlers, configuration
# precedence resolution, online control-plane HTTP/TLS client, and REPL).
add_library(teleneko_server_cli_lib STATIC
  src/cli_context.cpp
  src/cli_user_device_commands.cpp
  src/cli_chat_commands.cpp
  src/cli_policy_audit_commands.cpp
  src/cli_invite_commands.cpp
  src/cli_keys_ops_commands.cpp
  src/cli_commands.cpp
  src/interactive_shell_repl.cpp
)

target_include_directories(teleneko_server_cli_lib PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

# Inject the repository SQL migration root so `teleneko init` and `doctor` can
# locate SQLite3/MySQL 8.0 schema files, and configure standalone Asio for the
# optional online daemon control-plane invalidation client (`BD-1`).
# Note: project-wide version macros (e.g., TELENEKO_VERSION) are propagated
# from the root build via `teleneko_project_options`.
target_compile_definitions(teleneko_server_cli_lib PRIVATE
  TELENEKO_MIGRATIONS_DIR="${CMAKE_SOURCE_DIR}/migrations"
  ASIO_STANDALONE
  ASIO_NO_DEPRECATED
)

# Link Track A storage/audit/crypto libraries, Linux process hardening helpers,
# OpenSSL (EVP SHA-256, TLS 1.3 control-plane client, secure cleansing), CLI11,
# and repository-wide compiler warning/hardening flags.
target_link_libraries(teleneko_server_cli_lib
  PUBLIC
    teleneko_server_track_a
    teleneko_server_hardening
    OpenSSL::SSL
    OpenSSL::Crypto
    CLI11::CLI11
  PRIVATE
    teleneko_project_options
)

# Thin standalone executable wrapping `main()` -> hardening -> REPL / CLI11.
add_executable(teleneko
  src/main.cpp
)

target_link_libraries(teleneko
  PRIVATE
    teleneko_server_cli_lib
    teleneko_project_options
)
