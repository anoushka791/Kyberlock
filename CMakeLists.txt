cmake_minimum_required(VERSION 3.10)
project(secure_transfer)

set(CMAKE_CXX_STANDARD 17)

add_executable(pqc-tool
    main.cpp
    cli/cli_handler.cpp
    crypto/crypto.cpp
)

target_include_directories(pqc-tool PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/cli
    ${CMAKE_CURRENT_SOURCE_DIR}/crypto
)

find_library(OQS_LIB oqs REQUIRED)
target_link_libraries(pqc-tool PRIVATE ${OQS_LIB})

find_package(OpenSSL REQUIRED)
target_link_libraries(pqc-tool PRIVATE OpenSSL::Crypto)

target_link_libraries(pqc-tool PRIVATE argtable2)

