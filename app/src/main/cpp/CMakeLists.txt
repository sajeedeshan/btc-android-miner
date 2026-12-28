cmake_minimum_required(VERSION 3.22.1)
project("sha256d_miner" LANGUAGES CXX)

add_library(sha256d_miner SHARED
    miner_jni.cpp
)

target_compile_options(sha256d_miner PRIVATE
    -O3
    -DNDEBUG
    -fvisibility=hidden
)

if(ANDROID_ABI STREQUAL "arm64-v8a")
    target_compile_options(sha256d_miner PRIVATE -march=armv8-a+sha2)
endif()

find_library(log-lib log)
target_link_libraries(sha256d_miner ${log-lib})
