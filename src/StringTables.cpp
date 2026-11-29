// GetStringTable's chain: this process's, the cache, then the published manifest and its file
// (KeyFinders' HTTPS GET), the file checked against the manifest's SHA-256.

#include <wolff/StringTables.h>
#include <wolff/Keys.h>

#include "KeyFinders.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstring>
#include <cwctype>
#include <format>
#include <fstream>
#include <mutex>
#include <sstream>
#include <vector>

namespace wolff
{
namespace
{
    // the data repository (github.com/Kenshin9977/wolff-string-tables): its manifest, the files beside it
    constexpr const char* TablesRoot = "https://raw.githubusercontent.com/Kenshin9977/wolff-string-tables/main/";
    constexpr size_t MaxTable = 16 << 20;

    // the exe as it is now: a table cached for it holds while these do
    struct Stamp
    {
        std::wstring Source;   // normalised, lower case
        uint64_t Size = 0;
        uint64_t WriteTime = 0;
        bool operator==(const Stamp&) const = default;
    };

    bool StampOf(const std::filesystem::path& Exe, Stamp& Out)
    {
        WIN32_FILE_ATTRIBUTE_DATA A;
        if (!GetFileAttributesExW(Exe.c_str(), GetFileExInfoStandard, &A) || (A.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return false;
        std::error_code Ec;
        Out.Source = std::filesystem::absolute(Exe, Ec).lexically_normal().wstring();
        std::transform(Out.Source.begin(), Out.Source.end(), Out.Source.begin(), [](wchar_t C) { return (wchar_t)std::towlower(C); });
        Out.Size = ((uint64_t)A.nFileSizeHigh << 32) | A.nFileSizeLow;
        Out.WriteTime = ((uint64_t)A.ftLastWriteTime.dwHighDateTime << 32) | A.ftLastWriteTime.dwLowDateTime;
        return true;
    }

    std::string Utf8(const std::wstring& W)
    {
        const auto U = std::filesystem::path(W).u8string();
        return std::string(U.begin(), U.end());
    }
    std::wstring Wide(const std::string& Utf8) { return std::filesystem::path(std::u8string(Utf8.begin(), Utf8.end())).wstring(); }

    // a profile's name as the data repository spells its folders
    bool PlainName(std::string_view S)
    {
        return !S.empty() && S.size() < 64 &&
               std::all_of(S.begin(), S.end(), [](char C) { return (C >= 'a' && C <= 'z') || (C >= '0' && C <= '9') || C == '_'; });
    }

    std::string Sha256(const std::string& S) { return keyfind::Sha256Hex((const uint8_t*)S.data(), S.size()); }

    // what this process got for a profile and exe (Text empty: none, Error why)
    struct Got
    {
        std::string Profile;
        Stamp From;
        std::string Text, Error;
    };
    std::mutex Lock;
    std::vector<Got> Found;

    // ------------------------------------------------------------------ the cache
    std::filesystem::path CacheDirOf(const KeyOptions& O)
    {
        return O.CacheFile.empty() ? DefaultStringTableCacheDir() : O.CacheFile.parent_path() / "string_tables";
    }

    struct Cached
    {
        std::string Profile;
        Stamp From;
        std::string File, Sha256;   // File relative to the cache folder
    };

    std::vector<Cached> ReadIndex(const std::filesystem::path& Dir)
    {
        std::vector<Cached> Out;
        std::ifstream F(Dir / "index.json", std::ios::binary);
        if (!F) return Out;
        const auto J = nlohmann::json::parse(F, nullptr, false);
        if (!J.is_object() || J.value("format", "") != "wolff-string-tables-cache" || !J.contains("tables") || !J["tables"].is_array()) return Out;
        for (const auto& T : J["tables"])
        {
            if (!T.is_object()) continue;
            Cached C;
            C.Profile = T.value("profile", "");
            C.From.Source = Wide(T.value("source", ""));
            C.From.Size = T.value("size", (uint64_t)0);
            C.From.WriteTime = T.value("write_time", (uint64_t)0);
            C.File = T.value("file", "");
            C.Sha256 = T.value("sha256", "");
            if (PlainName(C.Profile) && !C.From.Source.empty() && !C.File.empty() && C.Sha256.size() == 64) Out.push_back(std::move(C));
        }
        return Out;
    }

    // the table's text, its index entry merged in (read, merged, written whole through a temporary
    // file: another process may write it too)
    void WriteCache(const std::filesystem::path& Dir, const Cached& New, const std::string& Text)
    {
        std::error_code Ec;
        std::filesystem::create_directories(Dir / New.Profile, Ec);
        const auto Put = [&](const std::filesystem::path& File, const std::string& Bytes) {
            auto Tmp = File;
            Tmp += L"." + std::to_wstring(GetCurrentProcessId()) + L".tmp";
            {
                std::ofstream F(Tmp, std::ios::binary | std::ios::trunc);
                F << Bytes;
                if (!F) return false;
            }
            if (MoveFileExW(Tmp.c_str(), File.c_str(), MOVEFILE_REPLACE_EXISTING)) return true;
            std::filesystem::remove(Tmp, Ec);
            return false;
        };
        if (!Put(Dir / New.File, Text)) return;
        auto All = ReadIndex(Dir);
        std::erase_if(All, [&](const Cached& C) { return C.Profile == New.Profile && C.From.Source == New.From.Source; });
        All.push_back(New);
        nlohmann::json Tables = nlohmann::json::array();
        for (const auto& C : All)
            Tables.push_back({ { "profile", C.Profile }, { "source", Utf8(C.From.Source) }, { "size", C.From.Size },
                               { "write_time", C.From.WriteTime }, { "file", C.File }, { "sha256", C.Sha256 } });
        Put(Dir / "index.json", nlohmann::json({ { "format", "wolff-string-tables-cache" }, { "version", 1 }, { "tables", Tables } }).dump(1));
    }

    bool FromCache(const std::filesystem::path& Dir, const std::string& Profile, const Stamp& From, std::string& Text)
    {
        for (const auto& C : ReadIndex(Dir))
        {
            if (C.Profile != Profile || !(C.From == From)) continue;
            std::ifstream F(Dir / Wide(C.File), std::ios::binary);
            std::ostringstream S;
            S << F.rdbuf();
            if (!F || Sha256(S.str()) != C.Sha256) return false;
            Text = S.str();
            return true;
        }
        return false;
    }

    // ------------------------------------------------------------------ the manifest
    bool Fetch(const std::string& Profile, const ExeBuild& Build, std::string& Text, std::string& Sha, std::string& Error)
    {
        std::string Body;
        if (!keyfind::HttpsGet(Wide(std::string(TablesRoot) + "manifest.json"), Body, Error))
        {
            Error = "the manifest of Kenshin9977/wolff-string-tables could not be read: " + Error;
            return false;
        }
        const auto J = nlohmann::json::parse(Body, nullptr, false);
        if (!J.is_object() || J.value("format", "") != "wolff-string-tables" || !J.contains("tables") || !J["tables"].is_object())
        {
            Error = "the manifest of Kenshin9977/wolff-string-tables is not one Wolff reads";
            return false;
        }
        const auto& Tables = J["tables"];
        const auto Of = Tables.find(Profile);
        if (Of != Tables.end() && Of->is_array())
            for (const auto& E : *Of)
            {
                if (!E.is_object() || E.value("size", (uint64_t)0) != Build.Size || E.value("pe_timestamp", (uint64_t)0) != Build.PeTimestamp) continue;
                const std::string File = E.value("file", ""), Want = E.value("sha256", "");
                // a path inside the repository (<profile>/<name>.txt), its hash given
                if (File.empty() || File.find("..") != std::string::npos || File.find(':') != std::string::npos || File[0] == '/' ||
                    Want.size() != 64)
                {
                    Error = "the manifest's entry for this build is malformed";
                    return false;
                }
                if (!keyfind::HttpsGet(Wide(std::string(TablesRoot) + File), Text, Error, MaxTable))
                {
                    Error = "the table " + File + " could not be read: " + Error;
                    return false;
                }
                if (Sha256(Text) != Want)
                {
                    Error = "the table " + File + " is not the one the manifest names (its SHA-256 differs)";
                    Text.clear();
                    return false;
                }
                Sha = Want;
                return true;
            }
        Error = std::format("no {} table is published for this build (exe of {} bytes, PE timestamp 0x{:08x})", Profile, Build.Size,
                            Build.PeTimestamp);
        return false;
    }
}

bool ReadExeBuild(const std::filesystem::path& Exe, ExeBuild& Out, std::string& Error)
{
    std::ifstream F(Exe, std::ios::binary);
    uint8_t Dos[0x40] = {};
    uint32_t Lfanew = 0, Sig = 0, Ts = 0;
    std::error_code Ec;
    const auto Size = std::filesystem::file_size(Exe, Ec);
    if (!F || Ec || !F.read((char*)Dos, sizeof(Dos)) || Dos[0] != 'M' || Dos[1] != 'Z')
    {
        Error = Exe.filename().string() + " is no exe";
        return false;
    }
    std::memcpy(&Lfanew, Dos + 0x3c, 4);
    F.seekg(Lfanew);
    if (!F.read((char*)&Sig, 4) || Sig != 0x00004550 || !F.seekg(Lfanew + 8) || !F.read((char*)&Ts, 4))
    {
        Error = Exe.filename().string() + " has no PE header";
        return false;
    }
    Out.Size = Size;
    Out.PeTimestamp = Ts;
    return true;
}

std::filesystem::path DefaultStringTableCacheDir()
{
    return DefaultKeyCacheFile().parent_path() / "string_tables";
}

bool GetStringTable(const Context& Ctx, std::string_view ProfileName, const std::filesystem::path& Exe, std::string& Out, std::string& Error)
{
    Out.clear();
    const std::string Profile(ProfileName);
    Stamp From;
    if (!PlainName(Profile) || !StampOf(Exe, From))
    {
        Error = PlainName(Profile) ? "no " + Exe.string() : "no such profile name '" + Profile + "'";
        return false;
    }
    std::lock_guard G(Lock);
    for (const auto& F : Found)
        if (F.Profile == Profile && F.From == From)
        {
            Out = F.Text;
            Error = F.Error;
            return !Out.empty();
        }
    const KeyOptions& O = Ctx.KeySearch;
    const auto Dir = CacheDirOf(O);
    Got Now{ Profile, From };
    const auto Find = [&] {
        if (O.UseCache && FromCache(Dir, Profile, From, Now.Text)) return;
        ExeBuild Build;
        if (!ReadExeBuild(Exe, Build, Now.Error)) return;
        if (!O.Network)
        {
            Now.Error = "not cached, and fetching it from Kenshin9977/wolff-string-tables is turned off (KeyOptions::Network)";
            return;
        }
        std::string Sha;
        if (!Fetch(Profile, Build, Now.Text, Sha, Now.Error))
        {
            Now.Text.clear();
            return;
        }
        if (O.UseCache) WriteCache(Dir, Cached{ Profile, From, std::format("{}/{:08x}.txt", Profile, Build.PeTimestamp), Sha }, Now.Text);
    };
    Find();
    Found.push_back(Now);
    Out = Now.Text;
    Error = Now.Error;
    return !Out.empty();
}
}
