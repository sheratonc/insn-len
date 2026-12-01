cmake_minimum_required(VERSION 3.15)
project(insn_len CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(insn_len INTERFACE)
target_include_directories(insn_len INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)

# Examples, tests, the benchmark and the CI checker are only built when this
# is the top-level project, not when it is consumed with add_subdirectory().
if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
    add_executable(demo examples/demo.cpp)
    add_executable(test_insn_len tests/test_insn_len.cpp)
    add_executable(bench bench/bench.cpp)
    add_executable(insnlen tools/insnlen.cpp)
    add_executable(check_lengths ci/check_lengths.cpp)

    foreach(target demo test_insn_len bench insnlen check_lengths)
        target_link_libraries(${target} PRIVATE insn_len)
        if(MSVC)
            target_compile_options(${target} PRIVATE /W4 /permissive-)
        else()
            target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
        endif()
    endforeach()
    target_include_directories(bench PRIVATE tools)

    enable_testing()
    add_test(NAME unit COMMAND test_insn_len ${CMAKE_CURRENT_SOURCE_DIR}/tests/corpus)
    add_test(NAME demo COMMAND demo)
    set_tests_properties(demo PROPERTIES PASS_REGULAR_EXPRESSION "relocated 3 instructions")

    # insnlen CLI: golden output and exit status on the fixture DLLs in tests/fixtures.
    function(insnlen_test name expected_rc args)
        add_test(NAME insnlen-${name}
                 COMMAND ${CMAKE_COMMAND} -DTOOL=$<TARGET_FILE:insnlen> "-DARGS=${args}"
                         -DWORKDIR=${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures
                         -DEXPECTED=${CMAKE_CURRENT_SOURCE_DIR}/tests/expected/insnlen-${name}.txt
                         -DEXPECTED_RC=${expected_rc}
                         -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_golden.cmake)
    endfunction()
    insnlen_test(export 0 "-n|6|sample64.dll|sample_hook_me")
    insnlen_test(cover 0 "--cover|14|sample64.dll|sample_hook_me")
    insnlen_test(avx512 0 "-n|5|sample64.dll|sample_add16")
    insnlen_test(x86 0 "-n|7|sample32.dll|sample_hook_me")
    insnlen_test(entry 0 "-n|2|sample64.dll")
    insnlen_test(rva 0 "-n|3|sample64.dll|0x1040")
    insnlen_test(hex 0 "--hex|66 2E 0F 1F 84 00 00 00 00 00 C4 E2 79 18 05 00 01 00 00 62 F1 7C 48 10 44 24 01 E8 00 00 00 00 C3")
    insnlen_test(hex-x86 0 "-m|x86|--hex|06 9A 01 02 03 04 05 06 C4 00 C5 F8 77 66 E8 FD FF")
    insnlen_test(color 0 "--color=always|-n|3|sample64.dll|sample_hook_me")
    insnlen_test(invalid 1 "--hex|90 06")
    insnlen_test(truncated 1 "--hex|48 8B 05 10")
    insnlen_test(cover-short 1 "--cover|14|--hex|48 89 5C 24 08 48 8B")
    insnlen_test(no-export 2 "sample64.dll|no_such_function")
    insnlen_test(missing-file 2 "does-not-exist.dll")
    insnlen_test(bad-hex 2 "--hex|48 8G")
endif()
