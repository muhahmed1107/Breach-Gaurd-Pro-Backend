cmake_minimum_required(VERSION 3.16)
project(breach_guard_pro CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(FetchContent)

FetchContent_Declare(
  crow
  GIT_REPOSITORY https://github.com/CrowCpp/Crow.git
  GIT_TAG v1.1.0
)
FetchContent_Declare(
  json
  GIT_REPOSITORY https://github.com/nlohmann/json.git
  GIT_TAG v3.11.3
)
FetchContent_MakeAvailable(crow json)

find_package(CURL REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(SQLite3 REQUIRED)

add_executable(breach_guard src/main.cpp)
target_link_libraries(breach_guard
  PRIVATE Crow::Crow nlohmann_json::nlohmann_json
          CURL::libcurl OpenSSL::SSL OpenSSL::Crypto SQLite::SQLite3
          pthread dl
)

add_executable(breach_tests tests/test_main.cpp)
target_link_libraries(breach_tests
  PRIVATE nlohmann_json::nlohmann_json
          OpenSSL::SSL OpenSSL::Crypto
          pthread
)

enable_testing()
add_test(NAME unit_tests COMMAND breach_tests)
