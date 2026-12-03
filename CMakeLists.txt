cmake_minimum_required(VERSION 3.16)
project(apex-search LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

add_compile_options(-Wall -Wextra)

file(GLOB APEX_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/source/*.cpp)

add_executable(apex ${APEX_SOURCES})

find_package(Threads REQUIRED)
target_link_libraries(apex PRIVATE Threads::Threads)

install(TARGETS apex RUNTIME DESTINATION bin)

enable_testing()
add_test(NAME selftest COMMAND apex --selftest)

#[[
# standard build command
cmake -S . -B build/ -DCMAKE_BUILD_TYPE=Release
cmake --build build/ --parallel
]]