#pragma once

#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>

// 
// Named Pipe JSON-RPC-ish protocol:
// - client sends: [uint32_le length][UTF-8 json payload]
// - server replies: [uint32_le length][UTF-8 json payload]
//
// Requests:
// { "cmd": "health" }
// { "cmd": "get_recent_alerts", "count": 100 }
// { "cmd": "get_graph_snapshot" }
//
// Response:
// { "ok": true, "data": ... } or { "ok": false, "error": "..." }

class NamedPipeServer
{
public:
    using JsonHandler = std::function<std::string(const std::string& requestJson)>;

    explicit NamedPipeServer(std::wstring pipeName);
    ~NamedPipeServer();

    void setHandler(JsonHandler handler);

    bool start();
    void stop();

private:
    void serverThreadMain();
    static constexpr int MAX_CLIENTS = 16;
    std::atomic<int> m_activeClients{ 0 };
    static bool readExact(HANDLE h, void* buffer, DWORD size);
    static bool writeExact(HANDLE h, const void* buffer, DWORD size);
    void serveClient(HANDLE pipe);
    std::wstring m_pipeName;
    JsonHandler m_handler;

    std::atomic<bool> m_running{ false };
    std::thread m_thread;
};