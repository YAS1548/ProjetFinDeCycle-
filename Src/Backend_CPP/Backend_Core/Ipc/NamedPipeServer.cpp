#include "NamedPipeServer.h"
#include <sddl.h>
#include <algorithm>
#include <vector>

static std::string MakeError(const std::string& message)
{
    // minimal JSON string escaping for quotes/backslashes
    std::string escaped;
    escaped.reserve(message.size() + 8);
    for (char c : message) {
        if (c == '\\' || c == '"') {
            escaped.push_back('\\');
        }
        escaped.push_back(c);
    }
    return std::string("{\"ok\":false,\"error\":\"") + escaped + "\"}";
}

static std::string MakeOk(const std::string& dataJson)
{
    // dataJson is expected to already be valid JSON
    return std::string("{\"ok\":true,\"data\":") + dataJson + "}";
}

NamedPipeServer::NamedPipeServer(std::wstring pipeName)
    : m_pipeName(std::move(pipeName))
{
}

NamedPipeServer::~NamedPipeServer()
{
    stop();
}

void NamedPipeServer::setHandler(JsonHandler handler)
{
    m_handler = std::move(handler);
}

bool NamedPipeServer::start()
{
    if (m_running.exchange(true)) {
        return true;
    }

    m_thread = std::thread(&NamedPipeServer::serverThreadMain, this);
    return true;
}

void NamedPipeServer::stop()
{
    if (!m_running.exchange(false)) {
        return;
    }

    // Réveiller un éventuel ConnectNamedPipe bloquant
    HANDLE h = CreateFileW(
        m_pipeName.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
    }

    // Attendre que tous les clients se terminent (max 5 secondes)
    for (int i = 0; i < 50 && m_activeClients.load() > 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    if (m_thread.joinable()) {
        m_thread.join();
    }
}

bool NamedPipeServer::readExact(HANDLE h, void* buffer, DWORD size)
{
    DWORD total = 0;
    auto* out = static_cast<unsigned char*>(buffer);
    while (total < size) {
        DWORD read = 0;
        if (!ReadFile(h, out + total, size - total, &read, nullptr)) {
            return false;
        }
        if (read == 0) {
            return false;
        }
        total += read;
    }
    return true;
}

bool NamedPipeServer::writeExact(HANDLE h, const void* buffer, DWORD size)
{
    DWORD total = 0;
    const auto* in = static_cast<const unsigned char*>(buffer);
    while (total < size) {
        DWORD written = 0;
        if (!WriteFile(h, in + total, size - total, &written, nullptr)) {
            return false;
        }
        if (written == 0) {
            return false;
        }
        total += written;
    }
    return true;
}
void NamedPipeServer::serveClient(HANDLE pipe)
{
    // Single-client loop: read requests until disconnect.
    while (m_running.load()) {
        uint32_t len = 0;
        if (!readExact(pipe, &len, sizeof(len))) {
            break;
        }

        if (len == 0 || len > (8 * 1024 * 1024)) {
            const std::string err = MakeError("invalid message length");
            const uint32_t outLen = static_cast<uint32_t>(err.size());
            (void)writeExact(pipe, &outLen, sizeof(outLen));
            (void)writeExact(pipe, err.data(), outLen);
            break;
        }

        std::vector<char> buf(len);
        if (!readExact(pipe, buf.data(), len)) {
            break;
        }

        const std::string requestJson(buf.begin(), buf.end());
        std::string response;

        try {
            if (m_handler) {
                response = m_handler(requestJson);
            }
            else {
                response = R"({"ok":false,"error":"no handler configured"})";
            }
        }
        catch (...) {
            response = R"({"ok":false,"error":"handler exception"})";
        }

        const uint32_t outLen = static_cast<uint32_t>(response.size());
        if (!writeExact(pipe, &outLen, sizeof(outLen))) {
            break;
        }
        if (!writeExact(pipe, response.data(), outLen)) {
            break;
        }
        FlushFileBuffers(pipe);
    }

    FlushFileBuffers(pipe);
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
    m_activeClients.fetch_sub(1);
}
void NamedPipeServer::serverThreadMain()
{
    PSECURITY_DESCRIPTOR psd = nullptr;
    const wchar_t* sddl = L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";
    SECURITY_ATTRIBUTES sa = { sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE };

    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, SDDL_REVISION_1, &psd, nullptr))
    {
        sa.lpSecurityDescriptor = psd;
    }

    while (m_running.load()) {
        HANDLE pipe = CreateNamedPipeW(
            m_pipeName.c_str(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,   // ← CHANGÉ ICI
            1024 * 1024,
            1024 * 1024,
            0,
            &sa);

        if (pipe == INVALID_HANDLE_VALUE) {
            m_running.store(false);
            if (psd) LocalFree(psd);
            return;
        }

        BOOL connected = ConnectNamedPipe(pipe, nullptr)
            ? TRUE
            : (GetLastError() == ERROR_PIPE_CONNECTED);

        if (!connected) {
            CloseHandle(pipe);
            continue;
        }

        // Vérifier la limite de clients
        if (m_activeClients.load() >= MAX_CLIENTS) {
            // Trop de clients, refuser poliment
            const std::string busy = MakeError("server busy");
            const uint32_t outLen = static_cast<uint32_t>(busy.size());
            (void)writeExact(pipe, &outLen, sizeof(outLen));
            (void)writeExact(pipe, busy.data(), outLen);
            FlushFileBuffers(pipe);
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
            continue;
        }

        // Lancer un thread dédié pour ce client
        m_activeClients.fetch_add(1);
        std::thread([this, pipe]() {
            serveClient(pipe);
            }).detach();
    }

    if (psd) {
        LocalFree(psd);
    }
}