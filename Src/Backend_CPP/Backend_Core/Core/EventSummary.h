#pragma once

#include "SecurityEvent.h"
#include <cstring>
#include <string>

struct EventSummary {
    EventType type;
    uint64_t timestamp_ms;
    uint32_t pid;

    union Data {
        struct {
            char dst_ip[16];
            uint16_t dst_port;
        } network;

        struct {
            wchar_t object_path[260];
        } object_ref;

        struct {
            uint32_t target_pid;
            wchar_t target_name[128];
        } process_access;
    } data;

    EventSummary()
        : type(EventType::Unknown), timestamp_ms(0), pid(0) {
        memset(&data, 0, sizeof(data));
    }

    static EventSummary FromEvent(const SecurityEvent& ev) {
        EventSummary sum;
        sum.type = ev.type;
        sum.timestamp_ms = ev.timestamp_ms;
        sum.pid = ev.pid;

        switch (ev.type) {
        case EventType::NetworkConnect:
        case EventType::NetworkTraffic:
            strncpy_s(sum.data.network.dst_ip, ev.dst_ip.c_str(), 15);
            sum.data.network.dst_ip[15] = '\0';
            sum.data.network.dst_port = ev.dst_port;
            break;

        case EventType::FileCreate:
        case EventType::FileRead:
        case EventType::FileWrite:
        case EventType::FileDelete:
        case EventType::ModuleLoad:
        case EventType::RegistryCreate:
        case EventType::RegistrySetValue:
        case EventType::RegistryDelete:
        case EventType::RegistryRename:
        case EventType::GenericObjectOperation:
            wcsncpy_s(sum.data.object_ref.object_path, ev.details.c_str(), 259);
            sum.data.object_ref.object_path[259] = L'\0';
            break;

        case EventType::ProcessAccess:
            sum.data.process_access.target_pid = ev.target_pid;
            wcsncpy_s(sum.data.process_access.target_name, ev.target_process_name.c_str(), 127);
            sum.data.process_access.target_name[127] = L'\0';
            break;

        default:
            break;
        }

        return sum;
    }
};
