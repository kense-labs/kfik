cmake_minimum_required(VERSION 3.20)
project(kgateway_native C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(WIN32)
    set(KFIK_OPENSSL_ROOT "$ENV{OPENSSL_ROOT_DIR}")
    if(NOT KFIK_OPENSSL_ROOT)
        set(KFIK_OPENSSL_ROOT "C:/Program Files/OpenSSL-Win64")
    endif()
    set(KFIK_DEPS_ROOT "$ENV{KFIK_DEPS_DIR}")
    if(NOT KFIK_DEPS_ROOT)
        set(KFIK_DEPS_ROOT "C:/kfik-deps")
    endif()

    find_library(KFIK_SSL_LIB
        NAMES libssl_static libssl ssl
        PATHS "${KFIK_OPENSSL_ROOT}/lib/VC/x64/MT" "${KFIK_OPENSSL_ROOT}/lib" "${KFIK_DEPS_ROOT}/lib"
        NO_DEFAULT_PATH REQUIRED)
    find_library(KFIK_CRYPTO_LIB
        NAMES libcrypto_static libcrypto crypto
        PATHS "${KFIK_OPENSSL_ROOT}/lib/VC/x64/MT" "${KFIK_OPENSSL_ROOT}/lib" "${KFIK_DEPS_ROOT}/lib"
        NO_DEFAULT_PATH REQUIRED)
    find_library(KFIK_SQLITE3_LIB
        NAMES sqlite3 libsqlite3
        PATHS "${KFIK_DEPS_ROOT}/lib"
        NO_DEFAULT_PATH REQUIRED)
    find_library(KFIK_ZLIB_LIB
        NAMES zlib zlibstatic z
        PATHS "${KFIK_DEPS_ROOT}/lib"
        NO_DEFAULT_PATH REQUIRED)
    find_library(KFIK_YAML_LIB
        NAMES yaml libyaml
        PATHS "${KFIK_DEPS_ROOT}/lib"
        NO_DEFAULT_PATH REQUIRED)
    find_library(KFIK_BROTLIENC_LIB
        NAMES brotlienc libbrotlienc
        PATHS "${KFIK_DEPS_ROOT}/lib"
        NO_DEFAULT_PATH REQUIRED)
else()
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
        set(PKG_CONFIG_USE_STATIC_LIBS TRUE)
    endif()

    find_package(OpenSSL REQUIRED)
    find_package(SQLite3 REQUIRED)
    find_package(ZLIB REQUIRED)
    find_package(Threads REQUIRED)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LIBYAML REQUIRED IMPORTED_TARGET yaml-0.1)
    pkg_check_modules(BROTLIENC REQUIRED IMPORTED_TARGET libbrotlienc)
    if(DEFINED ENV{KGATEWAY_STATIC_LINK})
        find_library(KFIK_BROTLIENC_STATIC NAMES brotlienc REQUIRED)
        find_library(KFIK_BROTLICOMMON_STATIC NAMES brotlicommon REQUIRED)
        set(KFIK_BROTLI_LIBS
            "${KFIK_BROTLIENC_STATIC}"
            "${KFIK_BROTLICOMMON_STATIC}")
    else()
        set(KFIK_BROTLI_LIBS PkgConfig::BROTLIENC)
    endif()
endif()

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

if(WIN32)
    target_include_directories(kgw_native PRIVATE
        "${KFIK_OPENSSL_ROOT}/include"
        "${KFIK_DEPS_ROOT}/include"
    )
    target_compile_definitions(kgw_native PRIVATE
        YAML_DECLARE_STATIC
        _CRT_SECURE_NO_WARNINGS
        WIN32_LEAN_AND_MEAN
    )
    if(MSVC AND NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        target_compile_options(kgw_native PRIVATE /experimental:c11atomics)
    endif()
    target_link_libraries(kgw_native PUBLIC
        "${KFIK_SSL_LIB}"
        "${KFIK_CRYPTO_LIB}"
        "${KFIK_SQLITE3_LIB}"
        "${KFIK_ZLIB_LIB}"
        "${KFIK_YAML_LIB}"
        "${KFIK_BROTLIENC_LIB}"
        ws2_32
        crypt32
        bcrypt
        advapi32
        user32
    )
else()
    target_link_libraries(kgw_native PUBLIC
        OpenSSL::SSL
        OpenSSL::Crypto
        SQLite::SQLite3
        ZLIB::ZLIB
        Threads::Threads
        PkgConfig::LIBYAML
        ${KFIK_BROTLI_LIBS}
    )
endif()
