cmake_minimum_required(VERSION 3.22.1)
project("sha256d_miner" LANGUAGES C CXX)

add_library(sha256d_miner SHARED
    miner_jni.cpp
    verus/haraka_portable.c
    verus/verus_multi.cpp
)

target_include_directories(sha256d_miner PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/verus
)

target_compile_options(sha256d_miner PRIVATE
    -O3
    -DNDEBUG
    -fvisibility=hidden
    -Wno-deprecated-declarations
    -Wno-unused-function
    -Wno-unused-variable
)

if(ANDROID_ABI STREQUAL "arm64-v8a")
    target_compile_options(sha256d_miner PRIVATE -march=armv8-a+crypto)
endif()

find_library(log-lib log)
target_link_libraries(sha256d_miner ${log-lib})
