cmake_minimum_required(VERSION 3.5)  # CMake version check
project(btcaddress VERSION 1.0)               # Create project "simple_example"
set(CMAKE_CXX_STANDARD 14)            # Enable c++14 standard
enable_testing()
# Add main.cpp file of project root directory as source file
file(GLOB_RECURSE SOURCE_FILES mainapp/src/*.cpp)
file(GLOB_RECURSE LIB_SOURCE_FILES libecdsaobj/src/*.cpp)
find_package(OpenSSL REQUIRED)
if(OPENSSL_FOUND)
message(STATUS "OpenSSL Lib: ${OPENSSL_LIBRARIES}")
endif()
find_package(wxWidgets COMPONENTS core base REQUIRED)
if(wxWidgets_FOUND)
    message(STATUS "USEFILE: ${wxWidgets_USE_FILE}")
    message(STATUS  "Include dir:${wxWidgets_INCLUDE_DIRS}")
    include(${wxWidgets_USE_FILE})
endif()
# Add executable target with source files listed in SOURCE_FILES variable
add_library(ecdsaobj STATIC ${LIB_SOURCE_FILES})
add_executable(wxbtctools.run ${SOURCE_FILES} )#mainapp/res.rc)



target_link_libraries(wxbtctools.run ecdsaobj ${wxWidgets_LIBRARIES} ${OPENSSL_LIBRARIES})
target_include_directories(ecdsaobj PRIVATE libecdsaobj/include)
target_include_directories (wxbtctools.run PRIVATE mainapp/include libecdsaobj/include ${wxWidgets_INCLUDE_DIRS})
# add_test(NAME test1 WORKING_DIRECTORY "${CMAKE_CURRENT_LIST_DIR}" 
#    COMMAND "${CMAKE_CURRENT_LIST_DIR}/build/Debug/wxbtctools.run" )#--privkey-bin privkey.bin)