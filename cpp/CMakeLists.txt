cmake_minimum_required(VERSION 3.24)

include(FetchContent)

FetchContent_Declare(
    nlohmann_json
    URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)

FetchContent_Declare(
    googletest
    URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.zip
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)

set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)

FetchContent_MakeAvailable(nlohmann_json googletest)

add_library(crs_guard_core STATIC
    src/audit_logger.cpp
    src/crypto_verifier.cpp
    src/guard_engine.cpp
    src/policy_engine.cpp
    src/scope_parser.cpp
)

target_compile_features(crs_guard_core PUBLIC cxx_std_20)

target_include_directories(crs_guard_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(crs_guard_core
    PUBLIC
        nlohmann_json::nlohmann_json
)

if(WIN32)
    target_compile_definitions(crs_guard_core
        PUBLIC
            WIN32_LEAN_AND_MEAN
            NOMINMAX
            _CRT_SECURE_NO_WARNINGS
    )
    target_link_libraries(crs_guard_core
        PUBLIC
            bcrypt
            crypt32
    )
endif()

if(MSVC)
    target_compile_options(crs_guard_core PRIVATE /W4 /permissive- /EHsc)
else()
    target_compile_options(crs_guard_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

# Shared C-ABI Bridge Library (crs_guard_ffi.dll) for Python interoperability
add_library(crs_guard_ffi SHARED
    src/guard_ffi.cpp
)

target_compile_definitions(crs_guard_ffi
    PRIVATE
        CRS_GUARD_FFI_EXPORTS
)

target_link_libraries(crs_guard_ffi
    PRIVATE
        crs_guard_core
)

if(MSVC)
    target_compile_options(crs_guard_ffi PRIVATE /W4 /permissive- /EHsc)
else()
    target_compile_options(crs_guard_ffi PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(crs_guard_cli
    src/main.cpp
)

target_link_libraries(crs_guard_cli
    PRIVATE
        crs_guard_core
)

if(MSVC)
    target_compile_options(crs_guard_cli PRIVATE /W4 /permissive- /EHsc)
endif()

add_executable(crs_guard_tests
    tests/test_scope_parser.cpp
    tests/test_crypto_verifier.cpp
    tests/test_policy_engine.cpp
    tests/test_audit_logger.cpp
    tests/test_adversarial_guard.cpp
)

target_include_directories(crs_guard_tests
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
)

target_link_libraries(crs_guard_tests
    PRIVATE
        crs_guard_core
        GTest::gtest_main
)

if(MSVC)
    target_compile_options(crs_guard_tests PRIVATE /W4 /permissive- /EHsc)
endif()

include(GoogleTest)
gtest_discover_tests(crs_guard_tests)
