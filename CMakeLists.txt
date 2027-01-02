cmake_minimum_required(VERSION 3.24)
project(teleneko VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(UNIX AND NOT APPLE)
  set(TELENEKO_IS_LINUX ON)
else()
  set(TELENEKO_IS_LINUX OFF)
endif()

option(TELENEKO_BUILD_SERVER "Build server-core and server-cli (x86-64 Linux only)" ${TELENEKO_IS_LINUX})
option(TELENEKO_BUILD_CLIENT "Build client-core and client-tui (x86-64 Windows & Linux)" ON)
option(TELENEKO_BUILD_TESTS "Build unit and integration tests" ON)
option(TELENEKO_ENABLE_VIDEO_PREVIEW "Enable optional LGPL FFmpeg in-memory video frame preview" OFF)
option(TELENEKO_WERROR "Treat compiler warnings as errors on teleneko targets" OFF)
option(TELENEKO_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer (GCC/Clang)" OFF)
option(TELENEKO_ENABLE_TSAN "Enable ThreadSanitizer (GCC/Clang; mutually exclusive with ASan/UBSan)" OFF)
option(TELENEKO_ENABLE_COVERAGE "Enable GCC/Clang line and branch coverage instrumentation (gcovr)" OFF)
option(TELENEKO_BUILD_FUZZERS "Build libFuzzer targets under tests/fuzz (requires Clang)" OFF)

if(TELENEKO_BUILD_SERVER AND NOT TELENEKO_IS_LINUX)
  message(FATAL_ERROR "server-core and server-cli are supported on x86-64 Linux only.")
endif()

# Shared compiler warning and sanitizer configuration
add_library(teleneko_project_options INTERFACE)
target_compile_definitions(teleneko_project_options INTERFACE
  TELENEKO_VERSION="${PROJECT_VERSION}"
)
if(WIN32)
  # Target Windows 10+ so Standalone Asio does not emit _WIN32_WINNT fallback #warning.
  target_compile_definitions(teleneko_project_options INTERFACE _WIN32_WINNT=0x0A00)
endif()
if(MSVC)
  target_compile_options(teleneko_project_options INTERFACE /W4 /permissive-)
  if(TELENEKO_WERROR)
    target_compile_options(teleneko_project_options INTERFACE /WX)
  endif()
else()
  target_compile_options(teleneko_project_options INTERFACE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion
    -Wno-unused-parameter)
  # Suppress known GCC 12 libstdc++/Asio coroutine false positives (fixed in GCC 13).
  if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS "13.0")
    target_compile_options(teleneko_project_options INTERFACE
      -Wno-stringop-overflow -Wno-restrict -Wno-mismatched-new-delete)
  endif()
  # Standalone Asio 1.22 (Debian 12) checks <experimental/coroutine> under Clang instead of
  # C++20 <coroutine>; explicitly enable standard C++20 coroutine support for Clang builds.
  if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_definitions(teleneko_project_options INTERFACE
      ASIO_HAS_CO_AWAIT=1
      ASIO_HAS_STD_COROUTINE=1)
  endif()
  if(TELENEKO_WERROR)
    target_compile_options(teleneko_project_options INTERFACE -Werror)
  endif()
  if(TELENEKO_ENABLE_SANITIZERS AND TELENEKO_ENABLE_TSAN)
    message(FATAL_ERROR "TELENEKO_ENABLE_SANITIZERS and TELENEKO_ENABLE_TSAN are mutually exclusive.")
  endif()
  if(TELENEKO_BUILD_FUZZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
      message(FATAL_ERROR "TELENEKO_BUILD_FUZZERS requires Clang (-DCMAKE_CXX_COMPILER=clang++).")
    endif()
    target_compile_options(teleneko_project_options INTERFACE
      -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer)
    target_link_options(teleneko_project_options INTERFACE
      -fsanitize=address,undefined -fno-omit-frame-pointer)
  elseif(TELENEKO_ENABLE_SANITIZERS)
    target_compile_options(teleneko_project_options INTERFACE
      -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(teleneko_project_options INTERFACE
      -fsanitize=address,undefined -fno-omit-frame-pointer)
  elseif(TELENEKO_ENABLE_TSAN)
    target_compile_options(teleneko_project_options INTERFACE
      -fsanitize=thread -fno-omit-frame-pointer -Wno-tsan -Wno-mismatched-new-delete)
    target_link_options(teleneko_project_options INTERFACE
      -fsanitize=thread -fno-omit-frame-pointer)
  endif()
  if(TELENEKO_ENABLE_COVERAGE)
    target_compile_options(teleneko_project_options INTERFACE --coverage -O0 -g)
    target_link_options(teleneko_project_options INTERFACE --coverage)
  endif()
endif()

# Core dependencies required by shared
find_package(OpenSSL 3.0 REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
find_package(Protobuf CONFIG QUIET)
if(NOT Protobuf_FOUND)
  find_package(Protobuf REQUIRED)
endif()

# Protocol buffers generated library
set(TELENEKO_PROTO_FILES
  "${CMAKE_CURRENT_SOURCE_DIR}/proto/control_frames.proto"
  "${CMAKE_CURRENT_SOURCE_DIR}/proto/message_content.proto"
  "${CMAKE_CURRENT_SOURCE_DIR}/proto/track_a_frames.proto"
  "${CMAKE_CURRENT_SOURCE_DIR}/proto/track_b_frames.proto"
  "${CMAKE_CURRENT_SOURCE_DIR}/proto/media_frames.proto"
)

add_library(teleneko_proto STATIC ${TELENEKO_PROTO_FILES})
target_link_libraries(teleneko_proto PUBLIC protobuf::libprotobuf)
target_include_directories(teleneko_proto PUBLIC "${CMAKE_CURRENT_BINARY_DIR}")
protobuf_generate(
  TARGET teleneko_proto
  IMPORT_DIRS "${CMAKE_CURRENT_SOURCE_DIR}/proto"
  PROTOC_OUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated_proto"
)
target_include_directories(teleneko_proto PUBLIC
  "${CMAKE_CURRENT_BINARY_DIR}/generated_proto"
  "${CMAKE_CURRENT_BINARY_DIR}/generated_proto/proto"
)

add_subdirectory(shared)

if(TELENEKO_BUILD_SERVER AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/server-core/CMakeLists.txt")
  add_subdirectory(server-core)
endif()

if(TELENEKO_BUILD_SERVER AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/server-cli/CMakeLists.txt")
  add_subdirectory(server-cli)
endif()

if(TELENEKO_BUILD_CLIENT AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/client-core/CMakeLists.txt")
  add_subdirectory(client-core)
endif()

if(TELENEKO_BUILD_CLIENT AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/client-tui/CMakeLists.txt")
  add_subdirectory(client-tui)
endif()

if(TELENEKO_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()

if(TELENEKO_BUILD_FUZZERS)
  add_subdirectory(tests/fuzz)
endif()
