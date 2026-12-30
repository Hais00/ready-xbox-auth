# SPDX-License-Identifier: GPL-3.0-only
cmake_minimum_required(VERSION 3.24)

set(CMAKE_OSX_DEPLOYMENT_TARGET "14.0" CACHE STRING "Minimum macOS deployment target")
set(CMAKE_OSX_ARCHITECTURES "arm64" CACHE STRING "Architecture")
project(ReadyXbox VERSION 1.0.0 LANGUAGES CXX)
if(NOT APPLE)
  message(FATAL_ERROR "ReadyXbox uses the macOS keychain and Security framework")
endif()
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

include(CTest)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Pass both to build without a download. source.json has the same pin.
set(READY_XBOX_JSON_INCLUDE "" CACHE PATH "Directory of nlohmann/json.hpp 3.11.3")
set(READY_XBOX_JSON_LICENSE "" CACHE FILEPATH "LICENSE.MIT of nlohmann JSON")
if(NOT READY_XBOX_JSON_INCLUDE)
  include(FetchContent)
  FetchContent_Declare(nlohmann_json
    URL https://codeload.github.com/nlohmann/json/tar.gz/v3.11.3
    URL_HASH SHA256=0d8ef5af7f9794e3263480193c491549b2ba6cc74bb018906202ada498a79406
    DOWNLOAD_NAME json-3.11.3.tar.gz
    SOURCE_SUBDIR none)
  FetchContent_MakeAvailable(nlohmann_json)
  set(READY_XBOX_JSON_INCLUDE "${nlohmann_json_SOURCE_DIR}/include")
  set(READY_XBOX_JSON_LICENSE "${nlohmann_json_SOURCE_DIR}/LICENSE.MIT")
endif()
if(NOT EXISTS "${READY_XBOX_JSON_INCLUDE}/nlohmann/json.hpp" OR NOT EXISTS "${READY_XBOX_JSON_LICENSE}")
  message(FATAL_ERROR "Set READY_XBOX_JSON_INCLUDE and READY_XBOX_JSON_LICENSE to nlohmann JSON 3.11.3")
endif()

execute_process(COMMAND /usr/bin/xcrun --show-sdk-path
  OUTPUT_VARIABLE sdk OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)

add_library(ReadyXboxCore STATIC
  src/AccountManager.cpp
  src/BCryptRSA.cpp
  src/CLEP.cpp
  src/Common.cpp
  src/CredentialStore.cpp
  src/HTTP.cpp
  src/Identity.cpp
  src/LiveSOAP.cpp
  src/MinecraftAuth.cpp
  src/OAuth.cpp
  src/SPLicense.cpp
  src/StoreLibrary.cpp
  src/XboxLive.cpp
  src/XboxStoreInstall.cpp
)
target_include_directories(ReadyXboxCore PUBLIC include)
target_include_directories(ReadyXboxCore SYSTEM PUBLIC "${READY_XBOX_JSON_INCLUDE}" "${sdk}/usr/include/libxml2")
target_link_libraries(ReadyXboxCore PUBLIC "${sdk}/usr/lib/libcurl.tbd" "${sdk}/usr/lib/libxml2.tbd"
  "-framework CoreFoundation" "-framework Security")
target_compile_options(ReadyXboxCore PRIVATE -Wall -Wextra)
set_target_properties(ReadyXboxCore PROPERTIES
  POSITION_INDEPENDENT_CODE ON
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
)

set(resources "${READY_XBOX_JSON_LICENSE}" "${CMAKE_CURRENT_SOURCE_DIR}/NOTICE" "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
add_library(ReadyXbox SHARED src/CABI.cpp include/ReadyXbox/ReadyXbox.h ${resources})
target_link_libraries(ReadyXbox PRIVATE ReadyXboxCore)
target_link_options(ReadyXbox PRIVATE -Wl,-dead_strip)
set_target_properties(ReadyXbox PROPERTIES
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
  FRAMEWORK TRUE
  FRAMEWORK_VERSION A
  MACOSX_FRAMEWORK_IDENTIFIER "app.ready.ReadyXbox"
  MACOSX_FRAMEWORK_BUNDLE_VERSION "${PROJECT_VERSION}"
  MACOSX_FRAMEWORK_SHORT_VERSION_STRING "${PROJECT_VERSION}"
  PUBLIC_HEADER include/ReadyXbox/ReadyXbox.h
  RESOURCE "${resources}"
  BUILD_WITH_INSTALL_NAME_DIR ON
  INSTALL_NAME_DIR "@rpath"
)
add_custom_command(TARGET ReadyXbox POST_BUILD
  COMMAND "${CMAKE_COMMAND}" -E make_directory "$<TARGET_BUNDLE_DIR:ReadyXbox>/Versions/A/Modules"
  COMMAND "${CMAKE_COMMAND}" -E copy_if_different
    "${CMAKE_CURRENT_SOURCE_DIR}/include/ReadyXbox/module.modulemap"
    "$<TARGET_BUNDLE_DIR:ReadyXbox>/Versions/A/Modules/module.modulemap"
  COMMAND "${CMAKE_COMMAND}" -E create_symlink
    "Versions/Current/Modules" "$<TARGET_BUNDLE_DIR:ReadyXbox>/Modules"
  VERBATIM
)

if(BUILD_TESTING)
  foreach(name IN ITEMS AccountTests KeychainTests LiveTests)
    add_executable(${name} tests/${name}.cpp)
    target_link_libraries(${name} PRIVATE ReadyXboxCore)
    add_test(NAME ${name} COMMAND ${name})
  endforeach()
endif()
