find_package(GTest REQUIRED)

add_executable(teleneko_shared_tests
  shared/shared_unit_tests.cpp
)

target_link_libraries(teleneko_shared_tests
  PRIVATE
    teleneko_shared
    GTest::gtest_main
    teleneko_project_options
)

include(GoogleTest)
gtest_discover_tests(teleneko_shared_tests)
