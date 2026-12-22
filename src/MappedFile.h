#pragma once

// A file read in place: mapped whole and read-only until destroyed (moved, never copied).

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

namespace wolff::detail
{
class MappedFile
{
public:
    MappedFile() = default;
    ~MappedFile() { Close(); }
    MappedFile(MappedFile&& O) noexcept : File(O.File), View(O.View), Bytes(O.Bytes)
    {
        O.File = INVALID_HANDLE_VALUE;
        O.View = nullptr;
        O.Bytes = 0;
    }
    MappedFile& operator=(MappedFile&& O) noexcept
    {
        if (this != &O)
        {
            Close();
            File = O.File, View = O.View, Bytes = O.Bytes;
            O.File = INVALID_HANDLE_VALUE, O.View = nullptr, O.Bytes = 0;
        }
        return *this;
    }
    MappedFile(const MappedFile&) = delete;
    MappedFile& operator=(const MappedFile&) = delete;

    // false when it is missing, empty or does not map (another one held before is let go)
    bool Open(const std::filesystem::path& Path)
    {
        Close();
        // the handle is kept as long as the view: without it, another process renaming a new file over this one frees it,
        // and the pages not read yet read as zeros, with no error
        File = CreateFileW(Path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (File == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER Size{};
        const HANDLE Map = GetFileSizeEx(File, &Size) && Size.QuadPart > 0 ? CreateFileMappingW(File, nullptr, PAGE_READONLY, 0, 0, nullptr) : nullptr;
        if (Map != nullptr)
        {
            View = MapViewOfFile(Map, FILE_MAP_READ, 0, 0, 0);
            CloseHandle(Map);
        }
        if (View == nullptr)
        {
            Close();
            return false;
        }
        Bytes = (size_t)Size.QuadPart;
        return true;
    }
    void Close()
    {
        if (View != nullptr) UnmapViewOfFile(View);
        if (File != INVALID_HANDLE_VALUE) CloseHandle(File);
        File = INVALID_HANDLE_VALUE;
        View = nullptr;
        Bytes = 0;
    }

    const uint8_t* data() const { return static_cast<const uint8_t*>(View); }
    size_t size() const { return Bytes; }
    bool IsOpen() const { return View != nullptr; }

private:
    HANDLE File = INVALID_HANDLE_VALUE;
    void* View = nullptr;
    size_t Bytes = 0;
};

// From renamed over To, even while a MappedFile reads To, here or in another process: it goes on reading the file it
// opened, whole. False when Windows refuses.
inline bool ReplaceMapped(const std::filesystem::path& From, const std::filesystem::path& To)
{
    std::error_code Ec;
    const std::wstring Name = std::filesystem::absolute(To, Ec).make_preferred().wstring();
    const HANDLE F = Ec ? INVALID_HANDLE_VALUE
                        : CreateFileW(From.c_str(), DELETE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                      FILE_ATTRIBUTE_NORMAL, nullptr);
    if (F != INVALID_HANDLE_VALUE)
    {
        // a POSIX rename (NTFS, Windows 10 1607): MoveFileEx refuses a file open in place elsewhere
        constexpr auto RenameInfoEx = static_cast<FILE_INFO_BY_HANDLE_CLASS>(22);   // FileRenameInfoEx
        constexpr DWORD ReplaceIfExists = 1, PosixSemantics = 2;
        std::vector<uint8_t> Buffer(sizeof(FILE_RENAME_INFO) + Name.size() * sizeof(wchar_t));
        auto* Info = reinterpret_cast<FILE_RENAME_INFO*>(Buffer.data());
        const DWORD Flags = ReplaceIfExists | PosixSemantics;
        std::memcpy(Info, &Flags, sizeof(Flags));
        Info->FileNameLength = (DWORD)(Name.size() * sizeof(wchar_t));
        std::memcpy(Info->FileName, Name.data(), Info->FileNameLength);
        const bool Done = SetFileInformationByHandle(F, RenameInfoEx, Info, (DWORD)Buffer.size()) != 0;
        CloseHandle(F);
        if (Done) return true;
    }
    return MoveFileExW(From.c_str(), To.c_str(), MOVEFILE_REPLACE_EXISTING) != 0;
}
}
