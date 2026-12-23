cmake_minimum_required(VERSION 3.22)
project(NopenOS_API3 LANGUAGES C)
set(NPA_RUNTIME_DIR "" CACHE PATH "NopenScript Runtime sources")
if(NOT NPA_RUNTIME_DIR)
    message(FATAL_ERROR "Set NPA_RUNTIME_DIR to the matching NopenScript Runtime")
endif()
if(NOT TARGET nopen_runtime)
    set(NOPEN_BUILD_CLI OFF CACHE BOOL "" FORCE)
    add_subdirectory("${NPA_RUNTIME_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/Runtime")
endif()
find_package(Python3 REQUIRED COMPONENTS Interpreter)
find_package(Threads REQUIRED)
set(api1 "${CMAKE_CURRENT_SOURCE_DIR}/../v1")
set(api2 "${CMAKE_CURRENT_SOURCE_DIR}/../v2")
set(sdk "${CMAKE_CURRENT_BINARY_DIR}/sdk")
file(GLOB api1_core CONFIGURE_DEPENDS "${api1}/src/*.c")
file(GLOB api2_core CONFIGURE_DEPENDS "${api2}/src/*.c")
set(generated)
foreach(version 1 2 3)
    set(dir "${CMAKE_CURRENT_SOURCE_DIR}/../v${version}")
    add_custom_command(OUTPUT "${sdk}/v${version}/api${version}_modules.inc"
        COMMAND Python3::Interpreter "${dir}/sdk/generate.py" "${sdk}/v${version}"
        DEPENDS "${dir}/sdk/generate.py" "${dir}/sdk/modules.tsv" "${api1}/sdk/generate.py" "${api1}/sdk/modules.tsv" "${api2}/sdk/modules.tsv"
        VERBATIM)
    list(APPEND generated "${sdk}/v${version}/api${version}_modules.inc")
endforeach()
# Generate into distinct directories: generator 1/2 must not overwrite the combined SDK.
# API3 SDK is separately generated for distribution by the root Makefile.
set(host "${api1}/host/posix.c")
if(WIN32)
    set(host "${api1}/host/windows.c")
endif()
add_library(nopen_api3 STATIC src/actor.c src/cancel.c src/cpu.c src/loop.c sdk/native.c
    "${api1}/sdk/native.c" "${api2}/sdk/native.c" ${api1_core} ${api2_core}
    ${host} "${api2}/host/system.c" ${generated})
set_target_properties(nopen_api3 PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF POSITION_INDEPENDENT_CODE ON)
target_include_directories(nopen_api3 PUBLIC include "${api1}/include" "${api2}/include"
    PRIVATE src "${api1}/src" "${api2}/src" "${sdk}/v1" "${sdk}/v2" "${sdk}/v3" "${NPA_RUNTIME_DIR}/src")
target_link_libraries(nopen_api3 PUBLIC nopen_runtime Threads::Threads)
if(WIN32)
    target_link_libraries(nopen_api3 PUBLIC bcrypt)
else()
    target_compile_definitions(nopen_api3 PRIVATE _GNU_SOURCE)
    target_link_libraries(nopen_api3 PUBLIC m)
endif()
if(NOT MSVC)
    target_compile_options(nopen_api3 PRIVATE -Wall -Wextra -Werror -pedantic)
endif()
