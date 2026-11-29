#pragma once

// The string cipher tables of the builds whose zones encrypt their texts (Modern Warfare 2019, Cold
// War, Vanguard, Modern Warfare III, Black Ops 6 and 7): one per build of a game's exe, published
// apart from Wolff (github.com/Kenshin9977/wolff-string-tables, data only) and fetched when asked,
// checked against the manifest's SHA-256, then cached per exe. Only the table of the exe's own
// build (its size and PE timestamp): never one for another build. README: "String tables".

#include <wolff/Context.h>

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

namespace wolff
{
    // What names a build: its exe's size and PE timestamp
    struct ExeBuild
    {
        uint64_t Size = 0;
        uint32_t PeTimestamp = 0;
    };

    // Exe's build; false with Error when it is no PE file
    bool ReadExeBuild(const std::filesystem::path& Exe, ExeBuild& Out, std::string& Error);

    // %LOCALAPPDATA%\wolff\string_tables: the tables, <profile>\<pe timestamp>.txt, and their
    // index, index.json (string_tables beside Ctx.KeySearch.CacheFile when that is given)
    std::filesystem::path DefaultStringTableCacheDir();

    // The text of zonekit profile Profile's string cipher table (strings.cipher.txt's format) for
    // the build of Exe (the game's exe in its install): from this process's, the cache (while the
    // exe keeps its size and last write time), else the published manifest's entry for the exe's
    // size and PE timestamp, downloaded and checked. Ctx.KeySearch: Network off, nothing is
    // downloaded; UseCache off, nothing is read from or written to the cache. False with Error when
    // none is published for that build (or it could not be fetched).
    bool GetStringTable(const Context& Ctx, std::string_view Profile, const std::filesystem::path& Exe, std::string& Out,
                        std::string& Error);
}
