cmake_minimum_required(VERSION 3.20)
project(NopenOS_API1 LANGUAGES C)

option(NPA_BUILD_HOST "Build the system host adapter" ON)

add_library(nopen_api1 STATIC
    src/core.c src/system.c src/text.c src/collection.c src/math.c src/time.c
    src/file.c src/json.c src/encoding.c)
target_include_directories(nopen_api1 PUBLIC include)
set_target_properties(nopen_api1 PROPERTIES
    C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF POSITION_INDEPENDENT_CODE ON)
if(MSVC)
    target_compile_options(nopen_api1 PRIVATE /W4 /WX /utf-8 /experimental:c11atomics)
else()
    target_compile_options(nopen_api1 PRIVATE -Wall -Wextra -Werror -pedantic)
    target_link_libraries(nopen_api1 PUBLIC m)
endif()

if(NPA_BUILD_HOST)
    if(WIN32)
        set(npa_host_source host/windows.c)
    else()
        set(npa_host_source host/posix.c)
    endif()
    add_library(nopen_api1_host STATIC ${npa_host_source})
    target_include_directories(nopen_api1_host PRIVATE src)
    target_link_libraries(nopen_api1_host PUBLIC nopen_api1)
    set_target_properties(nopen_api1_host PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
    if(MSVC)
        target_compile_options(nopen_api1_host PRIVATE /W4 /WX /utf-8 /experimental:c11atomics)
    else()
        target_compile_options(nopen_api1_host PRIVATE -Wall -Wextra -Werror -pedantic)
    endif()
endif()

set(NPA_RUNTIME_DIR "" CACHE PATH "Optional NopenScript Runtime source directory")
option(NPA_BUILD_TESTS "Build the SDK embedding test host" OFF)
if(NPA_RUNTIME_DIR)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    if(NOT TARGET nopen_runtime)
        add_subdirectory("${NPA_RUNTIME_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/Runtime" EXCLUDE_FROM_ALL)
    endif()
    set(sdk "${CMAKE_CURRENT_BINARY_DIR}/sdk")
    set(providers sistem konsol metin koleksiyon matematik zaman dosya json kodlama)
    set(manifests)
    foreach(provider IN LISTS providers)
        list(APPEND manifests "${sdk}/os.${provider}.npm2")
    endforeach()
    add_custom_command(
        OUTPUT "${sdk}/api1_modules.inc" "${sdk}/api1.editor.json" ${manifests}
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/sdk/generate.py" "${sdk}"
        DEPENDS sdk/generate.py sdk/modules.tsv
        VERBATIM)
    add_library(nopen_api1_script SHARED sdk/native.c "${sdk}/api1_modules.inc")
    target_include_directories(nopen_api1_script PRIVATE src "${sdk}" "${NPA_RUNTIME_DIR}/src")
    target_link_libraries(nopen_api1_script PUBLIC nopen_api1 nopen_runtime)
    set_target_properties(nopen_api1_script PROPERTIES
        C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF WINDOWS_EXPORT_ALL_SYMBOLS ON)
    if(MSVC)
        target_compile_options(nopen_api1_script PRIVATE /W4 /WX /utf-8 /experimental:c11atomics)
    else()
        target_compile_options(nopen_api1_script PRIVATE -Wall -Wextra -Werror -pedantic)
    endif()
    foreach(provider IN LISTS providers)
        add_library(nopen_os_${provider} SHARED sdk/plugin.c)
        target_include_directories(nopen_os_${provider} PRIVATE "${NPA_RUNTIME_DIR}/src")
        target_compile_definitions(nopen_os_${provider} PRIVATE NPA_PLUGIN_PROVIDER="os.${provider}")
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            # The host that calls npa_script_load already links the SDK.
            # Resolve npa_script_module there, without loading another DSO.
            target_include_directories(nopen_os_${provider} PRIVATE include)
            target_link_options(nopen_os_${provider} PRIVATE -nostartfiles -Wl,-z,relro,-z,now,-z,noexecstack)
        else()
            target_link_libraries(nopen_os_${provider} PRIVATE nopen_api1_script)
        endif()
        set_target_properties(nopen_os_${provider} PROPERTIES
            C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF
            BUILD_RPATH_USE_ORIGIN ON)
    endforeach()

    if(NPA_BUILD_TESTS)
        find_package(Threads REQUIRED)
        add_executable(api1-embed-test tests/embed.c)
        target_link_libraries(api1-embed-test PRIVATE nopen_api1_script Threads::Threads)
        set_target_properties(api1-embed-test PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
        target_compile_options(api1-embed-test PRIVATE -Wall -Wextra -Werror -pedantic)
    endif()
endif()
