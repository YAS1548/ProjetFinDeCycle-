#pragma once

#include <cstdint>
#include <string>
#include <chrono>
#include <unordered_map>
#include <functional>


// ==============================
// Source de l'evenement
// ==============================
enum class EventSource {
    ETW,
    WMI,
    SYSMON,
    Unknown
};

// ==============================
// Type d'evenement detecte - V2
// ==============================
enum class EventType {
    ProcessCreate,
    ProcessTerminate,
    ProcessAccess,
    ModuleLoad,
    NetworkConnect,
    NetworkTraffic,
    FileCreate,
    FileRead,
    FileWrite,
    FileDelete,
    RegistryCreate,
    RegistrySetValue,
    RegistryDelete,
    RegistryRename,
    PrivilegeChange,
    GenericObjectOperation,
    Unknown
};

// ==============================
// Structure principale d'un evenement securite
// ==============================
struct SecurityEvent
{
    // --------- Metadonnees generales ---------
    EventSource source = EventSource::Unknown;
    EventType type = EventType::Unknown;
    uint64_t timestamp_ms = 0;

    // --------- Identifiants processus ---------
    uint32_t pid = 0;
    uint32_t ppid = 0;

    // --------- Correlation processus ---------
    std::wstring process_guid;
    std::string  process_guid_str;      // v11 pre-computed narrow

    std::wstring parent_guid;
    std::string  parent_guid_str;       // v11

    // --------- Informations processus ---------
    std::wstring process_name;
    std::string  process_name_str;      // v11

    std::wstring parent_process_name;
    std::string  parent_process_name_str; // v11

    std::wstring command_line;
    std::string  command_line_str;      // v11

    std::wstring image_path;
    std::string  image_path_str;        // v11

    std::wstring user;

    // --------- Informations reseau ---------
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;

    // --------- Informations process access / cible ---------
    uint32_t target_pid = 0;
    std::wstring target_process_guid;
    std::string  target_process_guid_str;   // v11

    std::wstring target_process_name;
    std::string  target_process_name_str;   // v11

    // --------- Informations additionnelles ---------
    std::wstring machine_name;
    std::wstring details;
    std::string  details_str;                // v11

    std::unordered_map<std::string, std::string> attributes;//v9
    bool isElevated{ false };
    std::wstring integrityLevel;
    uint64_t sessionId{ 0 };

    SecurityEvent() = default;
    SecurityEvent(const SecurityEvent&) = default;

    SecurityEvent(SecurityEvent&& other) noexcept
        : source(other.source)
        , type(other.type)
        , timestamp_ms(other.timestamp_ms)
        , pid(other.pid)
        , ppid(other.ppid)
        , process_guid(std::move(other.process_guid))
        , process_guid_str(std::move(other.process_guid_str))
        , parent_guid(std::move(other.parent_guid))
        , parent_guid_str(std::move(other.parent_guid_str))
        , process_name(std::move(other.process_name))
        , process_name_str(std::move(other.process_name_str))
        , parent_process_name(std::move(other.parent_process_name))
        , parent_process_name_str(std::move(other.parent_process_name_str))
        , command_line(std::move(other.command_line))
        , command_line_str(std::move(other.command_line_str))
        , image_path(std::move(other.image_path))
        , image_path_str(std::move(other.image_path_str))
        , user(std::move(other.user))
        , src_ip(std::move(other.src_ip))
        , dst_ip(std::move(other.dst_ip))
        , src_port(other.src_port)
        , dst_port(other.dst_port)
        , target_pid(other.target_pid)
        , target_process_guid(std::move(other.target_process_guid))
        , target_process_guid_str(std::move(other.target_process_guid_str))
        , target_process_name(std::move(other.target_process_name))
        , target_process_name_str(std::move(other.target_process_name_str))
        , machine_name(std::move(other.machine_name))
        , details(std::move(other.details))
        , details_str(std::move(other.details_str))
        , attributes(std::move(other.attributes))
    {
        other.pid = 0;
        other.ppid = 0;
        other.src_port = 0;
        other.dst_port = 0;
        other.target_pid = 0;
    }

    SecurityEvent& operator=(const SecurityEvent&) = default;

    SecurityEvent& operator=(SecurityEvent&& other) noexcept {
        if (this != &other) {
            source = other.source;
            type = other.type;
            timestamp_ms = other.timestamp_ms;
            pid = other.pid;
            ppid = other.ppid;
            process_guid = std::move(other.process_guid);
            process_guid_str = std::move(other.process_guid_str);
            parent_guid = std::move(other.parent_guid);
            parent_guid_str = std::move(other.parent_guid_str);
            process_name = std::move(other.process_name);
            process_name_str = std::move(other.process_name_str);
            parent_process_name = std::move(other.parent_process_name);
            parent_process_name_str = std::move(other.parent_process_name_str);
            command_line = std::move(other.command_line);
            command_line_str = std::move(other.command_line_str);
            image_path = std::move(other.image_path);
            image_path_str = std::move(other.image_path_str);
            user = std::move(other.user);
            src_ip = std::move(other.src_ip);
            dst_ip = std::move(other.dst_ip);
            src_port = other.src_port;
            dst_port = other.dst_port;
            target_pid = other.target_pid;
            target_process_guid = std::move(other.target_process_guid);
            target_process_guid_str = std::move(other.target_process_guid_str);
            target_process_name = std::move(other.target_process_name);
            target_process_name_str = std::move(other.target_process_name_str);
            machine_name = std::move(other.machine_name);
            details = std::move(other.details);
            details_str = std::move(other.details_str);
            attributes = std::move(other.attributes);

            other.pid = 0;
            other.ppid = 0;
            other.src_port = 0;
            other.dst_port = 0;
            other.target_pid = 0;
        }
        return *this;
    }

    static uint64_t Now()
    {
        return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()
            ).count()
            );
    }
};

using EventCallback = std::function<void(const SecurityEvent&)>;