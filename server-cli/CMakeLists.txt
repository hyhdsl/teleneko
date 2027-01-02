if(NOT UNIX OR APPLE)
  message(FATAL_ERROR "server-cli is supported on x86-64 Linux only.")
endif()

find_package(CLI11 REQUIRED)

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

target_compile_definitions(teleneko_server_cli_lib PRIVATE
  TELENEKO_MIGRATIONS_DIR="${CMAKE_SOURCE_DIR}/migrations"
  ASIO_STANDALONE
  ASIO_NO_DEPRECATED
)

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

add_executable(teleneko
  src/main.cpp
)

target_link_libraries(teleneko
  PRIVATE
    teleneko_server_cli_lib
    teleneko_project_options
)
