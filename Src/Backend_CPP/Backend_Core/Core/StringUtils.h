#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <string>
inline std::string wstringToString(const std::wstring& wstr)
{
    if (wstr.empty()) return "";

    int size_needed = WideCharToMultiByte(
        CP_UTF8, 0,
        wstr.data(), (int)wstr.size(),
        nullptr, 0,
        nullptr, nullptr
    );
    if (size_needed <= 0 || size_needed > 65536) {
        return "";
    }
    std::string strTo(size_needed, 0);
    WideCharToMultiByte(
        CP_UTF8, 0,
        wstr.data(), (int)wstr.size(),
        strTo.data(), size_needed,
        nullptr, nullptr
    );

    return strTo;
}


inline std::wstring stringToWstring(const std::string& str)
{
    if (str.empty()) return L"";

    int size_needed = MultiByteToWideChar(
        CP_UTF8, 0,
        str.data(), (int)str.size(),
        nullptr, 0
    );

    std::wstring wstrTo(size_needed, 0);
    MultiByteToWideChar(
        CP_UTF8, 0,
        str.data(), (int)str.size(),
        wstrTo.data(), size_needed
    );

    return wstrTo;
}