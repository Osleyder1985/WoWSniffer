cmake_minimum_required(VERSION 3.24)
project(WoWSniffer VERSION 0.2.0 LANGUAGES CXX)

option(WOWSNIFFER_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(WOWSNIFFER_WITH_NPCAP "Build the optional Npcap live-capture backend" OFF)

add_executable(WoWSniffer
    src/main.cpp
    src/pkt_writer.cpp
    src/tcp_stream_reassembler.cpp
    src/tcp_segment_parser.cpp
    src/tcp_connection_tracker.cpp
    src/wow_frame_assembler.cpp
    src/retail_connection_preface.cpp
    src/retail_connection_preface_tracker.cpp
    src/trinitycore_v2_frame_assembler.cpp
    src/aes256_gcm.cpp
    src/trinitycore_v2_nonce_sequence.cpp
    src/trinitycore_v2_packet_decryptor.cpp
    src/trinitycore_v2_key_derivation.cpp
    src/trinitycore_v2_auth_state.cpp
)

target_compile_features(WoWSniffer PRIVATE cxx_std_20)
target_include_directories(WoWSniffer PRIVATE include)

if(WIN32)
    target_link_libraries(WoWSniffer PRIVATE bcrypt)
endif()

if(WOWSNIFFER_WITH_NPCAP)
    if(NOT WIN32)
        message(FATAL_ERROR "The Npcap backend is currently supported on Windows only.")
    endif()

    find_path(NPCAP_INCLUDE_DIR NAMES pcap.h
        HINTS "${NPCAP_SDK}/Include" "$ENV{NPCAP_SDK}/Include" "C:/Npcap SDK/Include")
    find_library(NPCAP_WPCAP_LIBRARY NAMES wpcap
        HINTS "${NPCAP_SDK}/Lib/x64" "$ENV{NPCAP_SDK}/Lib/x64" "C:/Npcap SDK/Lib/x64")
    find_library(NPCAP_PACKET_LIBRARY NAMES Packet
        HINTS "$ENV{NPCAP_SDK}/Lib/x64" "C:/Npcap SDK/Lib/x64")

    if(NOT NPCAP_INCLUDE_DIR OR NOT NPCAP_WPCAP_LIBRARY OR NOT NPCAP_PACKET_LIBRARY)
        message(FATAL_ERROR
            "Npcap SDK not found. Set NPCAP_SDK to the SDK directory containing Include and Lib/x64.")
    endif()

    target_sources(WoWSniffer PRIVATE src/capture.cpp)
    target_include_directories(WoWSniffer PRIVATE "${NPCAP_INCLUDE_DIR}")
    target_compile_definitions(WoWSniffer PRIVATE WOWSNIFFER_WITH_NPCAP=1)
    target_link_libraries(WoWSniffer PRIVATE
        "${NPCAP_WPCAP_LIBRARY}"
        "${NPCAP_PACKET_LIBRARY}"
        ws2_32
        iphlpapi
        version
    )
endif()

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

    add_executable(tcp_stream_reassembler_test
        tests/tcp_stream_reassembler_test.cpp
        src/tcp_stream_reassembler.cpp
    )
    target_compile_features(tcp_stream_reassembler_test PRIVATE cxx_std_20)
    target_include_directories(tcp_stream_reassembler_test PRIVATE include)
    add_test(NAME tcp_stream_reassembler_test COMMAND tcp_stream_reassembler_test)

    add_executable(tcp_segment_parser_test
        tests/tcp_segment_parser_test.cpp
        src/tcp_segment_parser.cpp
    )
    target_compile_features(tcp_segment_parser_test PRIVATE cxx_std_20)
    target_include_directories(tcp_segment_parser_test PRIVATE include)
    add_test(NAME tcp_segment_parser_test COMMAND tcp_segment_parser_test)

    add_executable(tcp_connection_tracker_test
        tests/tcp_connection_tracker_test.cpp
        src/tcp_connection_tracker.cpp
        src/tcp_stream_reassembler.cpp
    )
    target_compile_features(tcp_connection_tracker_test PRIVATE cxx_std_20)
    target_include_directories(tcp_connection_tracker_test PRIVATE include)
    add_test(NAME tcp_connection_tracker_test COMMAND tcp_connection_tracker_test)

    add_executable(client_build_test tests/client_build_test.cpp)
    target_compile_features(client_build_test PRIVATE cxx_std_20)
    target_include_directories(client_build_test PRIVATE include)
    add_test(NAME client_build_test COMMAND client_build_test)

    add_executable(retail_connection_preface_test
        tests/retail_connection_preface_test.cpp
        src/retail_connection_preface.cpp
    )
    target_compile_features(retail_connection_preface_test PRIVATE cxx_std_20)
    target_include_directories(retail_connection_preface_test PRIVATE include)
    add_test(NAME retail_connection_preface_test COMMAND retail_connection_preface_test)

    add_executable(retail_connection_preface_tracker_test
        tests/retail_connection_preface_tracker_test.cpp
        src/retail_connection_preface_tracker.cpp
        src/retail_connection_preface.cpp
    )
    target_compile_features(retail_connection_preface_tracker_test PRIVATE cxx_std_20)
    target_include_directories(retail_connection_preface_tracker_test PRIVATE include)
    add_test(NAME retail_connection_preface_tracker_test
        COMMAND retail_connection_preface_tracker_test)

    add_executable(wow_frame_assembler_test
        tests/wow_frame_assembler_test.cpp
        src/wow_frame_assembler.cpp
    )
    target_compile_features(wow_frame_assembler_test PRIVATE cxx_std_20)
    target_include_directories(wow_frame_assembler_test PRIVATE include)
    add_test(NAME wow_frame_assembler_test COMMAND wow_frame_assembler_test)

    add_executable(trinitycore_v2_frame_assembler_test
        tests/trinitycore_v2_frame_assembler_test.cpp
        src/trinitycore_v2_frame_assembler.cpp
    )
    target_compile_features(trinitycore_v2_frame_assembler_test PRIVATE cxx_std_20)
    target_include_directories(trinitycore_v2_frame_assembler_test PRIVATE include)
    add_test(NAME trinitycore_v2_frame_assembler_test
        COMMAND trinitycore_v2_frame_assembler_test)

    add_executable(aes256_gcm_test
        tests/aes256_gcm_test.cpp
        src/aes256_gcm.cpp
    )
    target_compile_features(aes256_gcm_test PRIVATE cxx_std_20)
    target_include_directories(aes256_gcm_test PRIVATE include)
    if(WIN32)
        target_link_libraries(aes256_gcm_test PRIVATE bcrypt)
    endif()
    add_test(NAME aes256_gcm_test COMMAND aes256_gcm_test)

    add_executable(trinitycore_v2_nonce_sequence_test
        tests/trinitycore_v2_nonce_sequence_test.cpp
        src/trinitycore_v2_nonce_sequence.cpp
    )
    target_compile_features(trinitycore_v2_nonce_sequence_test PRIVATE cxx_std_20)
    target_include_directories(trinitycore_v2_nonce_sequence_test PRIVATE include)
    add_test(NAME trinitycore_v2_nonce_sequence_test
        COMMAND trinitycore_v2_nonce_sequence_test)

    add_executable(trinitycore_v2_packet_decryptor_test
        tests/trinitycore_v2_packet_decryptor_test.cpp
        src/trinitycore_v2_packet_decryptor.cpp
        src/trinitycore_v2_nonce_sequence.cpp
        src/aes256_gcm.cpp
    )
    target_compile_features(trinitycore_v2_packet_decryptor_test PRIVATE cxx_std_20)
    target_include_directories(trinitycore_v2_packet_decryptor_test PRIVATE include)
    if(WIN32)
        target_link_libraries(trinitycore_v2_packet_decryptor_test PRIVATE bcrypt)
    endif()
    add_test(NAME trinitycore_v2_packet_decryptor_test
        COMMAND trinitycore_v2_packet_decryptor_test)

    add_executable(trinitycore_v2_key_derivation_test
        tests/trinitycore_v2_key_derivation_test.cpp
        src/trinitycore_v2_key_derivation.cpp
    )
    target_compile_features(trinitycore_v2_key_derivation_test PRIVATE cxx_std_20)
    target_include_directories(trinitycore_v2_key_derivation_test PRIVATE include)
    if(WIN32)
        target_link_libraries(trinitycore_v2_key_derivation_test PRIVATE bcrypt)
    endif()
    add_test(NAME trinitycore_v2_key_derivation_test
        COMMAND trinitycore_v2_key_derivation_test)

    add_executable(trinitycore_v2_auth_state_test
        tests/trinitycore_v2_auth_state_test.cpp
        src/trinitycore_v2_auth_state.cpp
    )
    target_compile_features(trinitycore_v2_auth_state_test PRIVATE cxx_std_20)
    target_include_directories(trinitycore_v2_auth_state_test PRIVATE include)
    add_test(NAME trinitycore_v2_auth_state_test
        COMMAND trinitycore_v2_auth_state_test)

    if(WOWSNIFFER_WITH_NPCAP)
        add_executable(tcp_stream_extraction_test
            tests/tcp_stream_extraction_test.cpp
            src/capture.cpp
            src/tcp_segment_parser.cpp
            src/tcp_connection_tracker.cpp
            src/tcp_stream_reassembler.cpp
            src/retail_connection_preface_tracker.cpp
            src/retail_connection_preface.cpp
        )
        target_compile_features(tcp_stream_extraction_test PRIVATE cxx_std_20)
        target_include_directories(tcp_stream_extraction_test PRIVATE include "${NPCAP_INCLUDE_DIR}")
        target_compile_definitions(tcp_stream_extraction_test PRIVATE WOWSNIFFER_WITH_NPCAP=1)
        target_link_libraries(tcp_stream_extraction_test PRIVATE
            "${NPCAP_WPCAP_LIBRARY}"
            "${NPCAP_PACKET_LIBRARY}"
            ws2_32
            iphlpapi
            version
        )
        add_test(NAME tcp_stream_extraction_test COMMAND tcp_stream_extraction_test)
        set_tests_properties(tcp_stream_extraction_test PROPERTIES TIMEOUT 90)
    endif()
endif()
