find_package(GTest REQUIRED)
include(GoogleTest)

add_executable(teleneko_shared_tests
  shared/shared_unit_tests.cpp
)

target_link_libraries(teleneko_shared_tests
  PRIVATE
    teleneko_shared
    GTest::gtest_main
    teleneko_project_options
)
gtest_discover_tests(teleneko_shared_tests)

if(TELENEKO_BUILD_SERVER AND TARGET teleneko_server_core)
  add_executable(teleneko_server_core_tests
    server/server_core_integration_tests.cpp
  )
  target_compile_definitions(teleneko_server_core_tests PRIVATE
    TELENEKO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
  )
  target_link_libraries(teleneko_server_core_tests
    PRIVATE
      teleneko_server_core
      GTest::gtest_main
      teleneko_project_options
  )
  gtest_discover_tests(teleneko_server_core_tests)

  add_executable(teleneko_control_plane_e2e_tests
    server/control_plane_e2e_tests.cpp
  )
  target_compile_definitions(teleneko_control_plane_e2e_tests PRIVATE
    TELENEKO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
  )
  target_link_libraries(teleneko_control_plane_e2e_tests
    PRIVATE
      teleneko_server_core
      GTest::gtest_main
      teleneko_project_options
  )
  gtest_discover_tests(teleneko_control_plane_e2e_tests)

  add_executable(teleneko_m3_crypto_stress_tests
    server/m3_crypto_and_stress_tests.cpp
  )
  target_compile_definitions(teleneko_m3_crypto_stress_tests PRIVATE
    TELENEKO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
  )
  target_link_libraries(teleneko_m3_crypto_stress_tests
    PRIVATE
      teleneko_server_core
      GTest::gtest_main
      teleneko_project_options
  )
  gtest_discover_tests(teleneko_m3_crypto_stress_tests)

  add_executable(teleneko_core_concurrency_tests
    server/core_concurrency_stress_tests.cpp
  )
  target_compile_definitions(teleneko_core_concurrency_tests PRIVATE
    TELENEKO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
  )
  target_link_libraries(teleneko_core_concurrency_tests
    PRIVATE
      teleneko_server_core
      GTest::gtest_main
      teleneko_project_options
  )
  gtest_discover_tests(teleneko_core_concurrency_tests)

  add_executable(teleneko_core_deep_tests
    server/core_deep_adversarial_and_fault_tests.cpp
  )
  target_compile_definitions(teleneko_core_deep_tests PRIVATE
    TELENEKO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
  )
  target_link_libraries(teleneko_core_deep_tests
    PRIVATE
      teleneko_server_core
      GTest::gtest_main
      teleneko_project_options
  )
  gtest_discover_tests(teleneko_core_deep_tests)

  if(TELENEKO_BUILD_CLIENT AND TARGET teleneko_client_core)
    add_executable(teleneko_tls_e2e_tests
      server/tls_e2e_session_tests.cpp
    )
    target_compile_definitions(teleneko_tls_e2e_tests PRIVATE
      TELENEKO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
    )
    target_link_libraries(teleneko_tls_e2e_tests
      PRIVATE
        teleneko_server_core
        teleneko_client_core
        GTest::gtest_main
        teleneko_project_options
    )
    gtest_discover_tests(teleneko_tls_e2e_tests)

    add_executable(teleneko_io_and_client_engine_tests
      server/io_standard_and_client_engine_tests.cpp
    )
    target_compile_definitions(teleneko_io_and_client_engine_tests PRIVATE
      TELENEKO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
    )
    target_link_libraries(teleneko_io_and_client_engine_tests
      PRIVATE
        teleneko_server_core
        teleneko_client_core
        GTest::gtest_main
        teleneko_project_options
    )
    gtest_discover_tests(teleneko_io_and_client_engine_tests)

    add_executable(teleneko_client_core_comprehensive_e2e_tests
      server/client_core_comprehensive_e2e_tests.cpp
    )
    target_compile_definitions(teleneko_client_core_comprehensive_e2e_tests PRIVATE
      TELENEKO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
    )
    target_link_libraries(teleneko_client_core_comprehensive_e2e_tests
      PRIVATE
        teleneko_server_core
        teleneko_client_core
        GTest::gtest_main
        teleneko_project_options
    )
    gtest_discover_tests(teleneko_client_core_comprehensive_e2e_tests)

    add_executable(teleneko_social_and_group_tests
      server/social_and_group_essentials_tests.cpp
    )
    target_compile_definitions(teleneko_social_and_group_tests PRIVATE
      TELENEKO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
    )
    target_link_libraries(teleneko_social_and_group_tests
      PRIVATE
        teleneko_server_core
        teleneko_client_core
        GTest::gtest_main
        teleneko_project_options
    )
    gtest_discover_tests(teleneko_social_and_group_tests)

    add_executable(teleneko_core_deep_concurrency_tests
      server/core_deep_concurrency_and_daemon_tests.cpp
    )
    target_compile_definitions(teleneko_core_deep_concurrency_tests PRIVATE
      TELENEKO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
      TELENEKO_SERVER_BIN="$<TARGET_FILE:teleneko-server>"
    )
    target_link_libraries(teleneko_core_deep_concurrency_tests
      PRIVATE
        teleneko_server_core
        teleneko_client_core
        GTest::gtest_main
        teleneko_project_options
    )
    add_dependencies(teleneko_core_deep_concurrency_tests teleneko-server)
    gtest_discover_tests(teleneko_core_deep_concurrency_tests)

    if(TARGET teleneko_server_cli_lib)
      add_executable(teleneko_core_resilience_tests
        server/core_resilience_network_and_dr_tests.cpp
      )
      target_compile_definitions(teleneko_core_resilience_tests PRIVATE
        TELENEKO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
        TELENEKO_SERVER_BIN="$<TARGET_FILE:teleneko-server>"
      )
      target_link_libraries(teleneko_core_resilience_tests
        PRIVATE
          teleneko_server_core
          teleneko_client_core
          teleneko_server_cli_lib
          GTest::gtest_main
          teleneko_project_options
      )
      add_dependencies(teleneko_core_resilience_tests teleneko-server)
      gtest_discover_tests(teleneko_core_resilience_tests)

      add_executable(teleneko_batch2_storage_cas_tests
        server/batch2_storage_cas_archive_tests.cpp
      )
      target_compile_definitions(teleneko_batch2_storage_cas_tests PRIVATE
        TELENEKO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
      )
      target_link_libraries(teleneko_batch2_storage_cas_tests
        PRIVATE
          teleneko_server_core
          teleneko_client_core
          teleneko_server_cli_lib
          GTest::gtest_main
          teleneko_project_options
      )
      gtest_discover_tests(teleneko_batch2_storage_cas_tests)

      add_executable(teleneko_batch3_totp_gpg_session_crypto_tests
        server/batch3_totp_gpg_session_crypto_tests.cpp
      )
      target_compile_definitions(teleneko_batch3_totp_gpg_session_crypto_tests PRIVATE
        TELENEKO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
      )
      target_link_libraries(teleneko_batch3_totp_gpg_session_crypto_tests
        PRIVATE
          teleneko_server_core
          teleneko_client_core
          teleneko_server_cli_lib
          GTest::gtest_main
          teleneko_project_options
      )
      gtest_discover_tests(teleneko_batch3_totp_gpg_session_crypto_tests)

      add_executable(teleneko_batch4_vault_ext3_pinning_sync_tests
        server/batch4_vault_ext3_pinning_sync_tests.cpp
      )
      target_compile_definitions(teleneko_batch4_vault_ext3_pinning_sync_tests PRIVATE
        TELENEKO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
      )
      target_link_libraries(teleneko_batch4_vault_ext3_pinning_sync_tests
        PRIVATE
          teleneko_server_core
          teleneko_client_core
          GTest::gtest_main
          teleneko_project_options
      )
      gtest_discover_tests(teleneko_batch4_vault_ext3_pinning_sync_tests)

      add_executable(teleneko_batch5_cli_keys_db3_hardening_tests
        server/batch5_cli_keys_db3_hardening_tests.cpp
      )
      target_compile_definitions(teleneko_batch5_cli_keys_db3_hardening_tests PRIVATE
        TELENEKO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
        TELENEKO_SERVER_BIN="$<TARGET_FILE:teleneko-server>"
        TELENEKO_CLI_BIN="$<TARGET_FILE:teleneko>"
      )
      target_link_libraries(teleneko_batch5_cli_keys_db3_hardening_tests
        PRIVATE
          teleneko_server_core
          teleneko_client_core
          teleneko_server_cli_lib
          GTest::gtest_main
          teleneko_project_options
      )
      add_dependencies(teleneko_batch5_cli_keys_db3_hardening_tests teleneko-server teleneko)
      gtest_discover_tests(teleneko_batch5_cli_keys_db3_hardening_tests)

      add_executable(teleneko_batch6_l3_forensics_and_golden_tests
        server/batch6_l3_forensics_and_golden_tests.cpp
      )
      target_compile_definitions(teleneko_batch6_l3_forensics_and_golden_tests PRIVATE
        TELENEKO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
        TELENEKO_SERVER_BIN="$<TARGET_FILE:teleneko-server>"
      )
      target_link_libraries(teleneko_batch6_l3_forensics_and_golden_tests
        PRIVATE
          teleneko_server_core
          teleneko_client_core
          GTest::gtest_main
          teleneko_project_options
      )
      add_dependencies(teleneko_batch6_l3_forensics_and_golden_tests teleneko-server)
      gtest_discover_tests(teleneko_batch6_l3_forensics_and_golden_tests)

      add_executable(teleneko_proxy_tunnel_e2e_tests
        server/proxy_tunnel_e2e_tests.cpp
      )
      target_compile_definitions(teleneko_proxy_tunnel_e2e_tests PRIVATE
        TELENEKO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
      )
      target_link_libraries(teleneko_proxy_tunnel_e2e_tests
        PRIVATE
          teleneko_server_core
          teleneko_client_core
          GTest::gtest_main
          teleneko_project_options
      )
      gtest_discover_tests(teleneko_proxy_tunnel_e2e_tests)
    endif()
  endif()
endif()

if(TELENEKO_BUILD_SERVER AND TARGET teleneko_server_cli_lib)
  add_executable(teleneko_server_cli_tests
    server/server_cli_tests.cpp
  )
  target_link_libraries(teleneko_server_cli_tests
    PRIVATE
      teleneko_server_cli_lib
      GTest::gtest_main
      teleneko_project_options
  )
  gtest_discover_tests(teleneko_server_cli_tests)
endif()

if(TELENEKO_BUILD_CLIENT AND TARGET teleneko_client_tui_lib)
  add_executable(teleneko_client_tests
    client/client_unit_tests.cpp
    client/client_core_deep_audit_tests.cpp
  )
  target_link_libraries(teleneko_client_tests
    PRIVATE
      teleneko_client_tui_lib
      GTest::gtest_main
      teleneko_project_options
  )
  gtest_discover_tests(teleneko_client_tests)
endif()
