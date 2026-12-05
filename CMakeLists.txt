cmake_minimum_required(VERSION 3.22)
project(hypervpn-client VERSION 1.0.2 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

add_compile_options(-Wall -Wextra -Wpedantic -Wno-unused-parameter)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

if(MINGW OR WIN32)
  find_path(SODIUM_INCLUDE_DIR sodium.h REQUIRED)
  find_library(SODIUM_LIBRARY NAMES sodium REQUIRED)
  add_library(sodium UNKNOWN IMPORTED)
  set_target_properties(sodium PROPERTIES
    IMPORTED_LOCATION "${SODIUM_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${SODIUM_INCLUDE_DIR}")
  add_library(PkgConfig::SODIUM ALIAS sodium)
else()
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
endif()

if(WIN32)
  enable_language(RC)
endif()

add_library(hvpn-core STATIC
  src/common/bytes.cpp
  src/common/config.cpp
  src/common/crypto.cpp
  src/common/log.cpp
  src/common/net.cpp
  src/common/protocol.cpp
  src/common/ratelimit.cpp
  src/common/util.cpp
  src/common/tun.cpp
  src/common/tun_linux.cpp
  src/common/tun_windows.cpp
)
target_include_directories(hvpn-core PUBLIC src)
target_link_libraries(hvpn-core PUBLIC PkgConfig::SODIUM OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

if(WIN32)
  target_compile_definitions(hvpn-core PUBLIC HVPN_WINDOWS=1 NOMINMAX WIN32_LEAN_AND_MEAN
    UNICODE _UNICODE _WIN32_WINNT=0x0601)
  target_link_libraries(hvpn-core PUBLIC ws2_32 iphlpapi shell32 advapi32 crypt32 bcrypt user32 gdi32)
else()
  target_compile_definitions(hvpn-core PUBLIC HVPN_LINUX=1)
endif()

if(WIN32)
  add_executable(hvpn-client WIN32
    src/client/gui_win32.cpp
    src/client/client.cpp
    src/client/client.rc
  )
  target_link_libraries(hvpn-client PRIVATE hvpn-core comctl32)
  if(MINGW)
    target_link_options(hvpn-client PRIVATE -static -static-libgcc -static-libstdc++)
  endif()
else()
  find_package(Qt6 REQUIRED COMPONENTS Widgets)
  add_executable(hvpn-client src/client/main_linux.cpp src/client/client.cpp)
  target_link_libraries(hvpn-client PRIVATE hvpn-core Qt6::Widgets)
  install(TARGETS hvpn-client RUNTIME DESTINATION bin)
endif()
