cmake_minimum_required(VERSION 3.10)
project(btcaddress VERSION 1.0 LANGUAGES CXX)

configure_file(mainapp/ding.wav ding.wav COPYONLY)
configure_file(mainapp/alert.wav alert.wav COPYONLY)
configure_file(
    btcaddress.desktop.in
    ${CMAKE_CURRENT_BINARY_DIR}/wxbtctools.run.desktop
    COPYONLY
)

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED)
find_package(wxWidgets REQUIRED COMPONENTS core base net)
find_package(CURL REQUIRED)
include(${wxWidgets_USE_FILE})
find_path(SECP256K1_INCLUDE_DIR NAMES secp256k1.h)
find_library(SECP256K1_LIBRARY NAMES secp256k1)
if(NOT SECP256K1_INCLUDE_DIR OR NOT SECP256K1_LIBRARY)
    message(FATAL_ERROR "libsecp256k1 headers and library are required for Bitcoin message signing")
endif()
find_path(QRENCODE_INCLUDE_DIR NAMES qrencode.h)
find_library(QRENCODE_LIBRARY NAMES qrencode)
if(NOT QRENCODE_INCLUDE_DIR OR NOT QRENCODE_LIBRARY)
    message(FATAL_ERROR "libqrencode headers and library are required to generate QR codes")
endif()

add_library(ecdsaobj STATIC
    libecdsaobj/src/applog.cpp
    libecdsaobj/src/base58.cpp
    libecdsaobj/src/base64.cpp
    libecdsaobj/src/combination.cpp
    libecdsaobj/src/ecdsaobj.cpp
    libecdsaobj/src/hash.cpp
    libecdsaobj/src/result.cpp
    libecdsaobj/src/segwit_addr.cpp
    libecdsaobj/src/utility.cpp
)
target_include_directories(ecdsaobj
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/libecdsaobj/include
    PRIVATE
        ${SECP256K1_INCLUDE_DIR}
)
target_link_libraries(ecdsaobj PUBLIC OpenSSL::Crypto ${SECP256K1_LIBRARY})

add_executable(wxbtctools.run
    mainapp/src/main.cpp
    mainapp/src/mainframe.cpp
)
target_include_directories(wxbtctools.run PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/mainapp/include
    ${QRENCODE_INCLUDE_DIR}
)
target_link_libraries(wxbtctools.run PRIVATE
    ecdsaobj
    ${wxWidgets_LIBRARIES}
    CURL::libcurl
    ${QRENCODE_LIBRARY}
)

install(TARGETS wxbtctools.run RUNTIME DESTINATION bin)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/wxbtctools.run.desktop
    DESTINATION share/applications
)
install(FILES mainapp/btcaddress-icon.png
    DESTINATION share/icons/hicolor/256x256/apps
    RENAME wxbtctools.run.png
)
