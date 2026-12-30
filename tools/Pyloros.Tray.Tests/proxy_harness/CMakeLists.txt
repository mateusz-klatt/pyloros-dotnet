cmake_minimum_required(VERSION 3.20)
project(pyloros_tray_proxy_harness LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(PYLOROS_CORE_SOURCE "" CACHE PATH "Path to the pinned mateusz-klatt/pyloros checkout")
if(NOT PYLOROS_CORE_SOURCE)
    message(FATAL_ERROR "PYLOROS_CORE_SOURCE must point to the pinned pyloros checkout")
endif()

find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto SSL)
find_package(Threads REQUIRED)

set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(PYLOROS_TEST_HOOKS OFF CACHE BOOL "" FORCE)
set(PYLOROS_BUILD_PAM OFF CACHE BOOL "" FORCE)
add_subdirectory("${PYLOROS_CORE_SOURCE}" "${CMAKE_CURRENT_BINARY_DIR}/core")

add_executable(pyloros_tray_proxy_harness
    main.cpp
    "${PYLOROS_CORE_SOURCE}/src/proxy_cli.cpp")
target_include_directories(pyloros_tray_proxy_harness PRIVATE "${PYLOROS_CORE_SOURCE}/src")
target_link_libraries(pyloros_tray_proxy_harness PRIVATE
    pyloros_diagnostics
    pyloros_remote_config
    pyloros_remote_transport
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads)
if(WIN32)
    target_link_libraries(pyloros_tray_proxy_harness PRIVATE ws2_32)
endif()
