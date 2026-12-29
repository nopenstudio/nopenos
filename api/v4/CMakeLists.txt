cmake_minimum_required(VERSION 3.20)
project(NopenOS_API4 LANGUAGES C)

if(WIN32)
    message(FATAL_ERROR "API 4 has no CreateProcessW/Windows terminal backend in this revision")
endif()
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID)
    message(FATAL_ERROR "API 4 currently builds on Linux and the Android NDK POSIX target")
endif()
if(ANDROID AND CMAKE_SYSTEM_VERSION LESS 28)
    message(FATAL_ERROR "API 4 requires Android API level 28 or newer")
endif()

find_package(Threads REQUIRED)
if(NOT TARGET nopen_api1)
    add_subdirectory(../v1 "${CMAKE_CURRENT_BINARY_DIR}/api1" EXCLUDE_FROM_ALL)
endif()

add_library(nopen_api4 STATIC
    src/context.c src/files.c src/process.c src/terminal.c src/admin.c
    ../../magma/orbit_admin.c ../../magma/sandbox.c ../../nopenium/protocol.c)
target_include_directories(nopen_api4 PUBLIC include PRIVATE src ../v1/src ../../include)
target_link_libraries(nopen_api4 PUBLIC nopen_api1 Threads::Threads)
set_target_properties(nopen_api4 PROPERTIES
    C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF POSITION_INDEPENDENT_CODE ON)
target_compile_definitions(nopen_api4 PRIVATE _GNU_SOURCE)
target_compile_options(nopen_api4 PRIVATE -Wall -Wextra -Werror)

option(NPA4_BUILD_TESTS "Build Linux API 4 contract tests" ON)
if(NPA4_BUILD_TESTS AND NOT ANDROID)
    enable_testing()
    add_executable(nopen_api4_test tests/shell.c)
    target_include_directories(nopen_api4_test PRIVATE src ../v1/src)
    target_link_libraries(nopen_api4_test PRIVATE nopen_api4)
    set_target_properties(nopen_api4_test PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
    add_test(NAME api4_contract COMMAND nopen_api4_test)
endif()
