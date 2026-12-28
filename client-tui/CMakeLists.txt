add_library(teleneko_client_tui_lib STATIC
  src/terminal_capability_probe.cpp
  src/inline_media_fallback_renderer.cpp
  src/markdown_terminal_renderer.cpp
)

target_include_directories(teleneko_client_tui_lib PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_link_libraries(teleneko_client_tui_lib
  PUBLIC
    teleneko_client_core
  PRIVATE
    teleneko_project_options
)

# Optional FTXUI integration when installed in host environment
find_package(ftxui QUIET)
if(ftxui_FOUND)
  target_link_libraries(teleneko_client_tui_lib PUBLIC ftxui::screen ftxui::dom ftxui::component)
  target_compile_definitions(teleneko_client_tui_lib PUBLIC TELENEKO_HAS_FTXUI=1)
endif()

add_executable(teleneko-tui
  src/main.cpp
)

target_link_libraries(teleneko-tui
  PRIVATE
    teleneko_client_tui_lib
    teleneko_project_options
)
