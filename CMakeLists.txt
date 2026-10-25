cmake_minimum_required(VERSION 3.20)
project(MagicNet VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)
if(WIN32 AND NOT MINGW)
    message(FATAL_ERROR "Windows builds currently require MSYS2 UCRT64 GCC and winpthreads.")
endif()

find_package(OpenSSL REQUIRED COMPONENTS Crypto)
find_package(SQLite3 REQUIRED)
if(TARGET SQLite3::SQLite3)
    set(MAGICNET_SQLITE_TARGET SQLite3::SQLite3)
else()
    set(MAGICNET_SQLITE_TARGET SQLite::SQLite3)
endif()
find_package(Threads REQUIRED)

set(MAGICNET_SOURCES
    lib/src/vector/vector.c lib/src/buffer.c lib/src/misc.c lib/src/platform.c
    lib/src/magicnet.c lib/src/shared.c lib/src/sharedmutexobj.c lib/src/nthread.c
    lib/src/council.c lib/src/reqres.c lib/src/events.c lib/src/init.c
    lib/src/block.c lib/src/log.c lib/src/settings.c lib/src/network.c
    lib/src/peer.c lib/src/signaling.c lib/src/cdownloader.c lib/src/database.c
    lib/src/wallet.c lib/src/key.c lib/src/sha256.c lib/src/banned.c lib/src/locks.c)
add_library(magicnet STATIC ${MAGICNET_SOURCES})
target_include_directories(magicnet PUBLIC lib/include PRIVATE lib/include/magicnet)
target_link_libraries(magicnet PUBLIC OpenSSL::Crypto ${MAGICNET_SQLITE_TARGET} Threads::Threads)
if(MINGW)
    find_library(WINPTHREAD_LIBRARY NAMES winpthread REQUIRED)
    target_link_libraries(magicnet PUBLIC ${WINPTHREAD_LIBRARY} ws2_32 advapi32)
endif()
if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    target_compile_options(magicnet PRIVATE -Wno-deprecated-declarations)
endif()

add_executable(magicnet-server server/main.c)
target_link_libraries(magicnet-server PRIVATE magicnet)

option(MAGICNET_BUILD_EXAMPLES "Build the existing command-line examples" ON)
if(MAGICNET_BUILD_EXAMPLES)
    foreach(example IN ITEMS MessageListener MessageSender BlockchainWriter MoneyTransfer
            MoneyTransactionList EventListener CouncilCertificate ReqResTest)
        add_executable(${example} example/${example}Application/main.c)
        target_link_libraries(${example} PRIVATE magicnet)
    endforeach()
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(test_core tests/test_core.c lib/src/buffer.c lib/src/vector/vector.c lib/src/misc.c)
    target_include_directories(test_core PRIVATE lib/include/magicnet)
    add_test(NAME core-security COMMAND test_core)

    add_executable(test_concurrency tests/test_concurrency.c lib/src/signaling.c
        lib/src/nthread.c lib/src/sharedmutexobj.c lib/src/reqres.c lib/src/vector/vector.c lib/src/locks.c)
    target_include_directories(test_concurrency PRIVATE lib/include lib/include/magicnet tests)
    target_compile_options(test_concurrency PRIVATE -include ${CMAKE_CURRENT_SOURCE_DIR}/tests/concurrency_compat.h)
    target_link_libraries(test_concurrency PRIVATE Threads::Threads)
    if(MINGW)
        target_link_libraries(test_concurrency PRIVATE ${WINPTHREAD_LIBRARY})
    endif()
    add_test(NAME concurrency COMMAND test_concurrency)

    add_executable(test_database_security tests/test_database_security.c
        lib/src/database.c lib/src/settings.c lib/src/key.c lib/src/misc.c lib/src/init.c)
    target_include_directories(test_database_security PRIVATE lib/include lib/include/magicnet)
    target_compile_options(test_database_security PRIVATE -ffunction-sections -fdata-sections
        -fno-asynchronous-unwind-tables -fno-unwind-tables -Wno-deprecated-declarations)
    target_link_options(test_database_security PRIVATE -Wl,--gc-sections)
    target_link_libraries(test_database_security PRIVATE OpenSSL::Crypto ${MAGICNET_SQLITE_TARGET} Threads::Threads)
    if(MINGW)
        target_link_libraries(test_database_security PRIVATE ${WINPTHREAD_LIBRARY} advapi32)
    endif()
    add_test(NAME database-security COMMAND test_database_security)

    add_executable(test_key_security tests/test_key_security.c lib/src/key.c lib/src/misc.c)
    target_include_directories(test_key_security PRIVATE lib/include lib/include/magicnet)
    target_compile_options(test_key_security PRIVATE -Wno-deprecated-declarations)
    target_link_libraries(test_key_security PRIVATE OpenSSL::Crypto Threads::Threads)
    if(MINGW)
        target_link_libraries(test_key_security PRIVATE ${WINPTHREAD_LIBRARY})
    endif()
    add_test(NAME key-security COMMAND test_key_security)

    add_executable(test_init_security tests/test_init_security.c)
    target_include_directories(test_init_security PRIVATE lib/include/magicnet)
    target_link_libraries(test_init_security PRIVATE magicnet)
    add_test(NAME private-storage COMMAND test_init_security)

    foreach(test IN ITEMS test_network_io test_network_packets test_event_downloader test_application_lifetime)
        add_executable(${test} tests/${test}.c)
        target_include_directories(${test} PRIVATE lib/include/magicnet)
        target_link_libraries(${test} PRIVATE magicnet)
        add_test(NAME ${test} COMMAND ${test})
    endforeach()
    foreach(test IN ITEMS test_core test_concurrency test_database_security
            test_key_security test_init_security test_network_io test_network_packets test_event_downloader test_application_lifetime)
        target_compile_options(${test} PRIVATE -UNDEBUG)
    endforeach()
    find_program(NODE_EXECUTABLE node)
    if(NODE_EXECUTABLE)
        add_test(NAME desktop-security COMMAND ${NODE_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_desktop_security.cjs)
    endif()
    set_tests_properties(core-security concurrency database-security key-security
        test_network_io test_network_packets test_event_downloader test_application_lifetime private-storage PROPERTIES TIMEOUT 60)
endif()
