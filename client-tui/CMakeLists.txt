# Static support library containing testable TUI rendering and terminal capability
# probing logic, kept separate from main.cpp so unit tests can link it directly.
add_library(teleneko_client_tui_lib STATIC
  src/terminal_capability_probe.cpp
  src/inline_media_fallback_renderer.cpp
  src/markdown_terminal_renderer.cpp
)

# Expose TUI headers to both the teleneko-tui executable and unit tests.
target_include_directories(teleneko_client_tui_lib PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

# Link against the headless client-core library and apply strict project compiler flags.
target_link_libraries(teleneko_client_tui_lib
  PUBLIC
    teleneko_client_core
  PRIVATE
    teleneko_project_options
)

# FTXUI integration: prefer a pre-installed system/vcpkg/Conan package, and fall back
# to fetching a pinned release tag (v5.0.0) via FetchContent for reproducible builds.
# Offline or air-gapped builds can disable fetching with -DTELENEKO_FETCH_FTXUI=OFF.
option(TELENEKO_FETCH_FTXUI
  "Automatically fetch FTXUI v5.0.0 via CMake FetchContent if not installed locally"
  ON)

find_package(ftxui QUIET)
if(NOT ftxui_FOUND AND TELENEKO_FETCH_FTXUI)
  include(FetchContent)
  # Disable FTXUI auxiliary targets (docs, examples, tests, install rules) to keep
  # configure and build times minimal and avoid polluting parent install manifests.
  set(FTXUI_BUILD_DOCS OFF CACHE BOOL "" FORCE)
  set(FTXUI_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
  set(FTXUI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  set(FTXUI_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
  # Pin explicitly to v5.0.0 with a shallow clone for supply-chain determinism.
  FetchContent_Declare(
    ftxui
    GIT_REPOSITORY https://github.com/ArthurSonzogni/FTXUI.git
    GIT_TAG v5.0.0
    GIT_SHALLOW TRUE
  )
  FetchContent_MakeAvailable(ftxui)
  set(ftxui_FOUND TRUE)
endif()

if(ftxui_FOUND)
  target_link_libraries(teleneko_client_tui_lib PUBLIC ftxui::screen ftxui::dom ftxui::component)
  # Expose compile-time feature macro so main.cpp and tests can report FTXUI availability.
  target_compile_definitions(teleneko_client_tui_lib PUBLIC TELENEKO_HAS_FTXUI=1)
  # Mark FTXUI public include directories as SYSTEM so strict warning flags
  # (-Wall/-Wextra/-Wconversion/-Werror) on teleneko targets do not fail on
  # third-party FTXUI headers.
  foreach(_ftxui_tgt IN ITEMS ftxui::screen ftxui::dom ftxui::component)
    if(TARGET ${_ftxui_tgt})
      get_target_property(_ftxui_inc ${_ftxui_tgt} INTERFACE_INCLUDE_DIRECTORIES)
      if(_ftxui_inc)
        target_include_directories(teleneko_client_tui_lib SYSTEM PUBLIC ${_ftxui_inc})
      endif()
    endif()
  endforeach()
endif()

# Final terminal client executable combining the TUI support library with the CLI entry point.
add_executable(teleneko-tui
  src/main.cpp
)

target_link_libraries(teleneko-tui
  PRIVATE
    teleneko_client_tui_lib
    teleneko_project_options
)
