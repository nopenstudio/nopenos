cmake_minimum_required(VERSION 3.20)
project(NopenOS_API35_Net LANGUAGES C)

set(NPA_RUNTIME_DIR "" CACHE PATH "Optional NopenScript Runtime source directory")
set(api1 "${CMAKE_CURRENT_SOURCE_DIR}/../v1")
set(api2 "${CMAKE_CURRENT_SOURCE_DIR}/../v2")

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

function(npa35_c11 target)
    set_target_properties(${target} PROPERTIES
        C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /WX /utf-8 /experimental:c11atomics)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Werror -pedantic)
    endif()
endfunction()

set(core
    "${api1}/src/core.c" "${api1}/src/system.c" "${api1}/src/text.c"
    "${api1}/src/collection.c" "${api1}/src/math.c" "${api1}/src/time.c"
    "${api1}/src/file.c" "${api1}/src/json.c" "${api1}/src/encoding.c"
    "${api2}/src/core2.c" "${api2}/src/bytes.c" "${api2}/src/crypto.c"
    "${api2}/src/deflate.c" "${api2}/src/zip.c" "${api2}/src/regex.c"
    "${api2}/src/log.c" "${api2}/src/store.c"
    src/net_core.c src/tls_openssl.c src/http.c src/ws.c)

if(WIN32)
    list(APPEND core src/net_windows.c "${api1}/host/windows.c" "${api2}/host/system.c")
else()
    list(APPEND core src/net_posix.c "${api1}/host/posix.c" "${api2}/host/system.c")
endif()

add_library(nopen_api35_objects OBJECT ${core})
target_include_directories(nopen_api35_objects PRIVATE
    include src "${api1}/include" "${api1}/src" "${api2}/include" "${api2}/src")
target_link_libraries(nopen_api35_objects PRIVATE OpenSSL::SSL OpenSSL::Crypto)
set_target_properties(nopen_api35_objects PROPERTIES POSITION_INDEPENDENT_CODE ON)
npa35_c11(nopen_api35_objects)

add_library(nopen_api35 STATIC $<TARGET_OBJECTS:nopen_api35_objects>)
add_library(nopen_api35_shared SHARED $<TARGET_OBJECTS:nopen_api35_objects>)
set_target_properties(nopen_api35_shared PROPERTIES OUTPUT_NAME nopen_api35 WINDOWS_EXPORT_ALL_SYMBOLS ON)

foreach(target nopen_api35 nopen_api35_shared)
    target_include_directories(${target} PUBLIC include "${api1}/include" "${api2}/include")
    target_link_libraries(${target} PUBLIC OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
    if(NOT MSVC)
        target_link_libraries(${target} PUBLIC m)
    endif()
    if(WIN32)
        target_link_libraries(${target} PUBLIC ws2_32 bcrypt)
    endif()
endforeach()

if(NPA_RUNTIME_DIR)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    if(NOT TARGET nopen_runtime)
        add_subdirectory("${NPA_RUNTIME_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/Runtime" EXCLUDE_FROM_ALL)
    endif()
    set(sdk "${CMAKE_CURRENT_BINARY_DIR}/sdk")
    add_custom_command(
        OUTPUT "${sdk}/api35_modules.inc" "${sdk}/api35.editor.json" "${sdk}/os.ag.npm2"
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/sdk/generate.py" "${sdk}"
        DEPENDS sdk/generate.py sdk/modules.tsv "${api1}/sdk/generate.py" "${api1}/sdk/modules.tsv" "${api2}/sdk/modules.tsv"
        VERBATIM)
    add_library(nopen_api35_script SHARED sdk/native.c "${sdk}/api35_modules.inc")
    target_include_directories(nopen_api35_script PRIVATE
        src "${api1}/src" "${api2}/src" "${sdk}" "${NPA_RUNTIME_DIR}/src")
    target_link_libraries(nopen_api35_script PUBLIC nopen_api35_shared nopen_runtime)
    set_target_properties(nopen_api35_script PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON BUILD_RPATH_USE_ORIGIN ON)
    npa35_c11(nopen_api35_script)

    add_library(nopen_os_ag SHARED sdk/plugin.c)
    target_include_directories(nopen_os_ag PRIVATE "${NPA_RUNTIME_DIR}/src")
    target_compile_definitions(nopen_os_ag PRIVATE NPA_PLUGIN_PROVIDER="os.ag")
    target_link_libraries(nopen_os_ag PRIVATE nopen_api35_script)
    set_target_properties(nopen_os_ag PROPERTIES BUILD_RPATH_USE_ORIGIN ON)
    npa35_c11(nopen_os_ag)
endif()
