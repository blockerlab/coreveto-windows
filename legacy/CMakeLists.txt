cmake_minimum_required(VERSION 3.16)
project(CoreVetoClassic C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(NOT DEFINED MBEDTLS_SRC_DIR)
  message(FATAL_ERROR "MBEDTLS_SRC_DIR must point to extracted mbedTLS 3.6.x source directory.")
endif()
if(NOT DEFINED GENERATED_DIR)
  message(FATAL_ERROR "GENERATED_DIR must point to directory containing generated ca_bundle.h.")
endif()

# Configure mbedTLS 3.6.x statically with XP-safe entropy (no bcrypt.dll)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
set(USE_SHARED_MBEDTLS_LIBRARY OFF CACHE BOOL "" FORCE)
set(USE_STATIC_MBEDTLS_LIBRARY ON CACHE BOOL "" FORCE)
set(DISABLE_PACKAGE_CONFIG_AND_INSTALL ON CACHE BOOL "" FORCE)

add_compile_definitions(
  MBEDTLS_USER_CONFIG_FILE="${CMAKE_CURRENT_SOURCE_DIR}/config/mbedtls_classic_config.h"
)

add_subdirectory(${MBEDTLS_SRC_DIR} ${CMAKE_BINARY_DIR}/mbedtls)

add_library(coreveto_classic_core STATIC
  src/ed25519_verify.c
  src/dns_wire.c
  src/blocklist.c
  src/keyword_match.c
  src/context_brain.c
  src/policy.c
)
target_include_directories(coreveto_classic_core PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${GENERATED_DIR}
  ${MBEDTLS_SRC_DIR}/include
)
target_link_libraries(coreveto_classic_core PUBLIC mbedcrypto m)
if(WIN32)
  target_compile_options(coreveto_classic_core PRIVATE -Wall -Wextra -Wno-unused-parameter -O2)
else()
  target_compile_options(coreveto_classic_core PRIVATE -Wall -Wextra -O2)
endif()

if(WIN32)
  add_executable(CoreVetoClassic WIN32
    src/platform_compat.c
    src/tls_client.c
    src/legacy_prereqs.c
    src/dns_server.c
    src/firewall_legacy.c
    src/hosts_manager.c
    src/browser_policy.c
    src/process_guard.c
    src/extension_watchdog.c
    src/window_guard.c
    src/frozen_screen.c
    src/service_host.c
    src/ui_win32.c
    src/main.c
    src/classic.rc
  )
  target_include_directories(CoreVetoClassic PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${GENERATED_DIR}
    ${MBEDTLS_SRC_DIR}/include
  )
  target_compile_options(CoreVetoClassic PRIVATE -Wall -Wextra -Wno-unused-parameter -O2 -ffunction-sections -fdata-sections)
  target_link_options(CoreVetoClassic PRIVATE -Wl,--gc-sections -s)
  target_link_libraries(CoreVetoClassic PRIVATE
    coreveto_classic_core
    mbedtls
    mbedx509
    mbedcrypto
    ws2_32
    advapi32
    user32
    gdi32
    crypt32
    shell32
    comctl32
    iphlpapi
    psapi
    ole32
    oleaut32
    wtsapi32
  )
else()
  enable_testing()
  add_executable(test_classic tests/test_classic.c)
  target_link_libraries(test_classic PRIVATE coreveto_classic_core mbedtls mbedx509 mbedcrypto)
  target_compile_options(test_classic PRIVATE -Wall -Wextra -O2)
  add_test(NAME test_classic COMMAND test_classic)
endif()
