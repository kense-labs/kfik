cmake_minimum_required(VERSION 3.20)
project(kgateway_native C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(APPLE)
    if(EXISTS "/opt/homebrew/opt/openssl/lib/cmake/OpenSSL")
        list(PREPEND CMAKE_PREFIX_PATH "/opt/homebrew/opt/openssl")
    elseif(EXISTS "/usr/local/opt/openssl/lib/cmake/OpenSSL")
        list(PREPEND CMAKE_PREFIX_PATH "/usr/local/opt/openssl")
    endif()
    if(EXISTS "/opt/homebrew/opt/sqlite")
        list(PREPEND CMAKE_PREFIX_PATH "/opt/homebrew/opt/sqlite")
    elseif(EXISTS "/usr/local/opt/sqlite")
        list(PREPEND CMAKE_PREFIX_PATH "/usr/local/opt/sqlite")
    endif()
endif()

if(DEFINED ENV{KGATEWAY_STATIC_LINK})
    set(CMAKE_FIND_LIBRARY_SUFFIXES ".a")
    set(OPENSSL_USE_STATIC_LIBS TRUE)
    set(ZLIB_USE_STATIC_LIBS TRUE)
endif()

find_package(OpenSSL REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(ZLIB REQUIRED)
find_package(Threads REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBYAML REQUIRED IMPORTED_TARGET yaml-0.1)

add_library(kgw_native STATIC
    native/kgw_acme.c
    native/kgw_sys.c
    native/kgw_crypto.c
    native/kgw_gcp_unicode.c
    native/kgw_tls.c
    native/kgw_wire.c
    native/kgw_sqlite.c
    native/kgw_yaml.c
)

target_include_directories(kgw_native PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/native"
)

target_link_libraries(kgw_native PUBLIC
    OpenSSL::SSL
    OpenSSL::Crypto
    SQLite::SQLite3
    ZLIB::ZLIB
    Threads::Threads
    PkgConfig::LIBYAML
)

if(DEFINED ENV{KGATEWAY_WIRE_ARCHIVE})
    set(wire_archive "$ENV{KGATEWAY_WIRE_ARCHIVE}")
    if(NOT EXISTS "${wire_archive}")
        message(FATAL_ERROR "The optional wire build requires the compiled Sentry archive")
    endif()
    target_compile_definitions(kgw_native PRIVATE KGW_WIRE_SENTRY=1)
    target_link_libraries(kgw_native PUBLIC "${wire_archive}")
    separate_arguments(wire_native_libs NATIVE_COMMAND "$ENV{KGATEWAY_WIRE_NATIVE_LIBS}")
    set(wire_framework_next FALSE)
    foreach(wire_lib IN LISTS wire_native_libs)
        if(wire_framework_next)
            find_library(wire_framework_${wire_lib} "${wire_lib}" REQUIRED)
            target_link_libraries(kgw_native PUBLIC "${wire_framework_${wire_lib}}")
            set(wire_framework_next FALSE)
        elseif(wire_lib STREQUAL "-framework")
            set(wire_framework_next TRUE)
        else()
            target_link_libraries(kgw_native PUBLIC "${wire_lib}")
        endif()
    endforeach()
endif()
