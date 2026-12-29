cmake_minimum_required(VERSION 3.24)
project(WoWSniffer VERSION 0.1.0 LANGUAGES CXX)

option(WOWSNIFFER_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)

add_executable(WoWSniffer
    src/main.cpp
    src/pkt_writer.cpp
)

target_compile_features(WoWSniffer PRIVATE cxx_std_20)
target_include_directories(WoWSniffer PRIVATE include)

if(MSVC)
    target_compile_options(WoWSniffer PRIVATE /W4 /permissive-)
    if(WOWSNIFFER_WARNINGS_AS_ERRORS)
        target_compile_options(WoWSniffer PRIVATE /WX)
    endif()
else()
    target_compile_options(WoWSniffer PRIVATE -Wall -Wextra -Wpedantic)
    if(WOWSNIFFER_WARNINGS_AS_ERRORS)
        target_compile_options(WoWSniffer PRIVATE -Werror)
    endif()
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(pkt_writer_test
        tests/pkt_writer_test.cpp
        src/pkt_writer.cpp
    )
    target_compile_features(pkt_writer_test PRIVATE cxx_std_20)
    target_include_directories(pkt_writer_test PRIVATE include)
    add_test(NAME pkt_writer_test COMMAND pkt_writer_test)
endif()
