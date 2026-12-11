cmake_minimum_required(VERSION 3.16)
project(BioUnlockCredentialProvider LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(BioUnlockCredentialProvider SHARED
    BioUnlockCredentialProvider.cpp
    BioUnlockCredentialProvider.def
)

target_link_libraries(BioUnlockCredentialProvider PRIVATE
    ole32
    secur32
    shlwapi
    advapi32
)
