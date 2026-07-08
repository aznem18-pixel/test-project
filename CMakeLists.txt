cmake_minimum_required(VERSION 3.15)
project(VGCEmulator CXX)

# ============================================================================
# Vanguard Gateway Emulator — CMake build
#
# Requirements:
#   - Visual Studio 2019+ (MSVC) with C++17
#   - Windows SDK 10.0+ (for winhttp, bcrypt, d3d11, etc.)
#   - Dear ImGui source files in an "imgui" subdirectory
#     (imgui.h, imgui.cpp, imgui_draw.cpp, imgui_tables.cpp, imgui_widgets.cpp,
#      imgui_impl_win32.h/.cpp, imgui_impl_dx11.h/.cpp)
#
# Build:
#   mkdir build && cd build
#   cmake .. -G "Visual Studio 17 2022" -A x64
#   cmake --build . --config Release
#
# The executable must run as Administrator (for hosts file edits, firewall
# rules, and service control). Right-click → Run as administrator, or set
# the manifest to require elevation (see AddManifest below).
# ============================================================================

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Force MSVC to use UTF-8 for source files (the code uses em-dashes, etc.)
if(MSVC)
    add_compile_options(/utf-8)
    add_compile_options(/W3)      # Reasonable warnings
    add_compile_options(/permissive-)  # Strict C++
    add_compile_options(/Zc:__cplusplus)  # Correct __cplusplus macro
    # Disable some noisy warnings from ImGui and Win32 headers
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
    add_compile_definitions(_WINSOCK_DEPRECATED_NO_WARNINGS)
    add_compile_definitions(WIN32_LEAN_AND_MEAN)
    add_compile_definitions(NOMINMAX)
endif()

# ============================================================================
# Source files
# Source files (.cpp/.h) can be either:
#   1. In the same directory as CMakeLists.txt, OR
#   2. In a "src" subdirectory
# We auto-detect which layout is used.
# ============================================================================

set(SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR})

# If src/ subdirectory exists and has main.cpp, use it. Otherwise use the
# same directory as CMakeLists.txt.
if(EXISTS "${SRC_DIR}/src/main.cpp")
    set(SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/src)
    message(STATUS "Using source directory: ${SRC_DIR}")
elseif(EXISTS "${SRC_DIR}/main.cpp")
    message(STATUS "Using source directory: ${SRC_DIR} (same as CMakeLists.txt)")
else()
    message(FATAL_ERROR
        "ERROR: Cannot find main.cpp.\n"
        "Looked in:\n"
        "  ${CMAKE_CURRENT_SOURCE_DIR}/main.cpp\n"
        "  ${CMAKE_CURRENT_SOURCE_DIR}/src/main.cpp\n"
        "Extract ALL .cpp and .h files from the zip to one of these locations.")
endif()

# Verify all required source files exist
set(REQUIRED_FILES
    main.cpp VGCEmulator.cpp GatewayClient.cpp PipeServer.cpp PipeSession.cpp
    ProtoUtils.cpp PacketBuilder.cpp Crypto.cpp ConsoleLogger.cpp
    Dashboard.cpp ServiceControl.cpp UuidExtractor.cpp
)
foreach(f ${REQUIRED_FILES})
    if(NOT EXISTS "${SRC_DIR}/${f}")
        message(FATAL_ERROR
            "ERROR: Source file not found: ${SRC_DIR}/${f}\n"
            "All .cpp and .h files must be in: ${SRC_DIR}\n"
            "Extract ALL files from the zip to this directory, then re-run cmake.")
    endif()
endforeach()

set(EMU_SOURCES
    ${SRC_DIR}/main.cpp
    ${SRC_DIR}/VGCEmulator.cpp
    ${SRC_DIR}/GatewayClient.cpp
    ${SRC_DIR}/PipeServer.cpp
    ${SRC_DIR}/PipeSession.cpp
    ${SRC_DIR}/ProtoUtils.cpp
    ${SRC_DIR}/PacketBuilder.cpp
    ${SRC_DIR}/Crypto.cpp
    ${SRC_DIR}/ConsoleLogger.cpp
    ${SRC_DIR}/Dashboard.cpp
    ${SRC_DIR}/ServiceControl.cpp
    ${SRC_DIR}/UuidExtractor.cpp
)

set(EMU_HEADERS
    ${SRC_DIR}/VGCEmulator.h
    ${SRC_DIR}/GatewayClient.h
    ${SRC_DIR}/PipeServer.h
    ${SRC_DIR}/PipeSession.h
    ${SRC_DIR}/ProtoUtils.h
    ${SRC_DIR}/PacketBuilder.h
    ${SRC_DIR}/Crypto.h
    ${SRC_DIR}/ConsoleLogger.h
    ${SRC_DIR}/Dashboard.h
    ${SRC_DIR}/ServiceControl.h
    ${SRC_DIR}/UuidExtractor.h
    ${SRC_DIR}/AntiDebug.h
)

# ============================================================================
# ImGui sources (expected in an "imgui" subdirectory)
# Adjust IMGUI_DIR if ImGui is elsewhere.
# Download from: https://github.com/ocornut/imgui
# You need: imgui.cpp, imgui_draw.cpp, imgui_tables.cpp, imgui_widgets.cpp
#           backends/imgui_impl_win32.cpp, backends/imgui_impl_dx11.cpp
# ============================================================================

# ImGui can be in: ./imgui, ./src/imgui, or a custom path via -DIMGUI_DIR
if(NOT DEFINED IMGUI_DIR)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/imgui/imgui.cpp")
        set(IMGUI_DIR "${CMAKE_CURRENT_SOURCE_DIR}/imgui")
    elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/imgui/imgui.cpp")
        set(IMGUI_DIR "${CMAKE_CURRENT_SOURCE_DIR}/src/imgui")
    else()
        set(IMGUI_DIR "${CMAKE_CURRENT_SOURCE_DIR}/imgui" CACHE PATH "Path to Dear ImGui source directory")
    endif()
endif()

# Verify ImGui files exist
set(IMGUI_REQUIRED
    ${IMGUI_DIR}/imgui.cpp
    ${IMGUI_DIR}/imgui.h
    ${IMGUI_DIR}/backends/imgui_impl_win32.cpp
    ${IMGUI_DIR}/backends/imgui_impl_dx11.cpp
)
foreach(f ${IMGUI_REQUIRED})
    if(NOT EXISTS "${f}")
        message(FATAL_ERROR
            "ERROR: ImGui file not found: ${f}\n"
            "Dear ImGui is required for the dashboard UI.\n"
            "Download it from https://github.com/ocornut/imgui\n"
            "and extract to: ${IMGUI_DIR}\n"
            "Or set -DIMGUI_DIR=C:/path/to/imgui when running cmake.")
    endif()
endforeach()

set(IMGUI_SOURCES
    ${IMGUI_DIR}/imgui.cpp
    ${IMGUI_DIR}/imgui_draw.cpp
    ${IMGUI_DIR}/imgui_tables.cpp
    ${IMGUI_DIR}/imgui_widgets.cpp
    ${IMGUI_DIR}/backends/imgui_impl_win32.cpp
    ${IMGUI_DIR}/backends/imgui_impl_dx11.cpp
)

set(IMGUI_INCLUDE_DIRS
    ${IMGUI_DIR}
    ${IMGUI_DIR}/backends
)

# ============================================================================
# Executable
# We use CONSOLE subsystem (the default) so logs are visible in a console
# window alongside the dashboard overlay. This is important for debugging —
# if the dashboard fails to init, the user can still see what's happening.
# Our code uses standard main(), not WinMain().
# ============================================================================

add_executable(${PROJECT_NAME} ${EMU_SOURCES} ${EMU_HEADERS} ${IMGUI_SOURCES})

target_include_directories(${PROJECT_NAME} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${IMGUI_INCLUDE_DIRS}
)

# ============================================================================
# Link libraries
# ============================================================================

target_link_libraries(${PROJECT_NAME} PRIVATE
    # System libraries (also linked via #pragma comment(lib, ...) in source)
    winhttp          # Gateway HTTP
    bcrypt           # Crypto
    crypt32          # PEM/DER conversion
    rpcrt4           # UUID generation
    ws2_32           # Winsock (firewall IP resolution)
    d3d11            # Dashboard rendering
    dxgi             # Dashboard swap chain
    dwmapi           # Window composition
    psapi            # Process info (anti-debug)
    advapi32         # Service control, registry, privileges
    iphlpapi         # Network info
    user32           # Window management
    gdi32            # GDI (fallback)
    shell32          # ShellExecute
    ole32            # COM
)

# ============================================================================
# Manifest — require admin elevation
# The emulator needs admin rights for:
#   - Editing C:\Windows\System32\drivers\etc\hosts
#   - Adding/removing firewall rules via netsh
#   - Starting/stopping services (vgc, vgk)
#   - Opening vgc.exe process for service control
#
# We use a .rc (resource) file to embed the manifest. This avoids the
# "level not equal in different manifest snippets" error that occurs when
# CMake's auto-generated manifest (asInvoker) conflicts with our custom
# manifest (requireAdministrator) during mt.exe merging.
# ============================================================================

# Generate the manifest file
set(MANIFEST_FILE ${CMAKE_BINARY_DIR}/${PROJECT_NAME}.manifest)
file(WRITE ${MANIFEST_FILE}
"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>
<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">
  <assemblyIdentity version=\"1.0.0.0\" processorArchitecture=\"*\" name=\"${PROJECT_NAME}\" type=\"win32\"/>
  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level=\"requireAdministrator\" uiAccess=\"false\"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">
    <application>
      <supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/>
    </application>
  </compatibility>
</assembly>
")

# Generate a .rc (resource) file that embeds the manifest.
# Resource ID 1, type 24 (RT_MANIFEST) = embedded manifest.
# Use ABSOLUTE path to the manifest so rc.exe finds it regardless of
# the working directory during compilation.
set(RC_FILE ${CMAKE_BINARY_DIR}/${PROJECT_NAME}_manifest.rc)
# Convert forward slashes to backslashes for Windows rc.exe
string(REPLACE "/" "\\\\" MANIFEST_FILE_WIN "${MANIFEST_FILE}")
file(WRITE ${RC_FILE}
"1 24 \"${MANIFEST_FILE_WIN}\"\n"
)

# Add the .rc file to the build — it gets compiled by rc.exe and linked
# into the exe as a resource. The manifest is then embedded in the PE.
target_sources(${PROJECT_NAME} PRIVATE ${RC_FILE})

# Tell the linker NOT to generate its own manifest — we're embedding ours
# via the .rc resource file. Without this, MSVC generates a default
# asInvoker manifest and mt.exe tries to merge it with ours, causing the
# "level not equal" conflict.
if(MSVC)
    set_target_properties(${PROJECT_NAME} PROPERTIES
        LINK_FLAGS "/MANIFEST:NO"
    )
endif()

# ============================================================================
# Output — put the exe in the download folder for easy access
# ============================================================================

set_property(TARGET ${PROJECT_NAME} PROPERTY OUTPUT_NAME "VGCEmulator")

# Copy to download directory after build (optional convenience)
# add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
#     COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:${PROJECT_NAME}> ${CMAKE_SOURCE_DIR}/../download/
# )

# ============================================================================
# Install (optional — for packaging)
# ============================================================================

install(TARGETS ${PROJECT_NAME} RUNTIME DESTINATION bin)
