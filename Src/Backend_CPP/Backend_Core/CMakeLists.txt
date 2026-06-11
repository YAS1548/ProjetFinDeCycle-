cmake_minimum_required(VERSION 3.15)
project(Backend_Core)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ============================================
# Chemins des bibliothèques
# ============================================

# Chemin d'installation de vcpkg
set(VCPKG_INSTALL_PATH "C:/vcpkg/installed/x64-windows")
set(KRABS_INCLUDE_DIR "${VCPKG_INSTALL_PATH}/include")

# Chemins du projet
set(PROJECT_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../..")
set(SHARED_DIR "${PROJECT_ROOT}/Shared")
set(BACKEND_CORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")

message(STATUS "Project Root: ${PROJECT_ROOT}")
message(STATUS "Shared Directory: ${SHARED_DIR}")

# ============================================
# Inclusion des répertoires
# ============================================

include_directories(
    ${BACKEND_CORE_DIR}
    ${BACKEND_CORE_DIR}/Sensors
    ${SHARED_DIR}
    ${KRABS_INCLUDE_DIR}
)
target_include_directories(Backend_Core PRIVATE 
    ${CMAKE_SOURCE_DIR}/Shared
    ${CMAKE_CURRENT_SOURCE_DIR}/Sensors
)
# ============================================
# Sources du projet
# ============================================

set(SOURCES
    main.cpp
    Offline/Apt29OfflinePipeline.cpp
    Engine.cpp
    DbManager.cpp
    NamedPipeServer.cpp
    Sensors/EtwMonitor.cpp
    Sensors/SensorManager.cpp
    Sensors/WmiMonitor.cpp
)

# ============================================
# Création de l'exécutable
# ============================================

add_executable(${PROJECT_NAME} ${SOURCES})

# ============================================
# Bibliothèques Windows 
# ============================================

target_link_libraries(${PROJECT_NAME}
    PRIVATE
    advapi32      # Pour ETW et Security
    ole32         # Pour COM (WMI)
    oleaut32      # Pour COM Automation
    wbemuuid      # Pour WMI
    user32        # Pour les fenêtres
    shell32       # Pour shell
    tdhl          # Pour ETW (Trace Data Helper Library)
    secur32       # Pour sécurité
    crypt32       # Pour crypto
    ws2_32        # Pour sockets (si nécessaire)
)

# ============================================
# Propriétés Windows
# ============================================

if(WIN32)
    target_compile_definitions(${PROJECT_NAME} PRIVATE
        _CRT_SECURE_NO_WARNINGS
        _SCL_SECURE_NO_WARNINGS
        WIN32_LEAN_AND_MEAN
        NOMINMAX
    )
    
    target_compile_options(${PROJECT_NAME} PRIVATE /W4 /EHsc)
endif()

# ============================================
# Répertoire de sortie
# ============================================

set_target_properties(${PROJECT_NAME} PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin/$<CONFIG>"
)
