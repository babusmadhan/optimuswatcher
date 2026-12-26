cmake_minimum_required(VERSION 3.24)
project(optimus_watcher_cef_host LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(USE_SANDBOX "Enable the CEF sandbox" OFF)

# Point CEF_ROOT to the extracted prebuilt CEF standard distribution:
# e.g. -DCEF_ROOT="C:/deps/cef_binary_windows64"
if(NOT DEFINED CEF_ROOT)
  set(CEF_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/cef_binary")
endif()

if(NOT EXISTS "${CEF_ROOT}/CMakeLists.txt")
  message(FATAL_ERROR
    "CEF prebuilt distribution not found at CEF_ROOT='${CEF_ROOT}'. "
    "Download a Windows 64-bit Standard Distribution from https://cef-builds.spotifycdn.com/index.html "
    "and pass -DCEF_ROOT=<path>.")
endif()

set(CMAKE_MODULE_PATH ${CMAKE_MODULE_PATH} "${CEF_ROOT}/cmake")
find_package(CEF REQUIRED)

add_subdirectory(${CEF_LIBCEF_DLL_WRAPPER_PATH} libcef_dll_wrapper)

add_executable(optimus_watcher WIN32
  src/main.cpp
  src/browser_client.cpp
)

target_include_directories(optimus_watcher PRIVATE
  include
  ${CEF_ROOT}
)

target_link_libraries(optimus_watcher PRIVATE
  libcef_dll_wrapper
  ${CEF_STANDARD_LIBS}
)

SET_EXECUTABLE_TARGET_PROPERTIES(optimus_watcher)
add_logical_target("libcef_lib" "${CEF_LIB_DEBUG}" "${CEF_LIB_RELEASE}")
target_link_libraries(optimus_watcher PRIVATE libcef_lib)

if(USE_SANDBOX)
  add_logical_target("cef_sandbox_lib" "${CEF_SANDBOX_LIB_DEBUG}" "${CEF_SANDBOX_LIB_RELEASE}")
  target_link_libraries(optimus_watcher PRIVATE cef_sandbox_lib)
endif()

COPY_FILES(optimus_watcher "${CEF_BINARY_FILES}" "${CEF_BINARY_DIR}" "$<TARGET_FILE_DIR:optimus_watcher>")
COPY_FILES(optimus_watcher "${CEF_RESOURCE_FILES}" "${CEF_RESOURCE_DIR}" "$<TARGET_FILE_DIR:optimus_watcher>")

