cmake_minimum_required(VERSION 3.16)
project(sinter-search LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

add_compile_options(-Wall -Wextra)
add_compile_definitions(_POSIX_C_SOURCE=200809L)

file(GLOB SINTER_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/source/*.c)

add_executable(sinter ${SINTER_SOURCES})

find_package(Threads REQUIRED)
target_link_libraries(sinter PRIVATE Threads::Threads)

install(TARGETS sinter RUNTIME DESTINATION bin)

enable_testing()
add_test(NAME selftest COMMAND sinter --selftest)

#[[
# standard build command
cmake -S . -B build/ -DCMAKE_BUILD_TYPE=Release
cmake --build build/ --parallel
]]