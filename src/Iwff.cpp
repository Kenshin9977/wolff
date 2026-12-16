// The "IWffa100" container shared by Modern Warfare 2019, Vanguard, Modern Warfare II, Modern Warfare III, Black Ops 6
// and Black Ops 7 (Iwff.h): one decoder, each header version's constants one Layout.

#include <wolff/FastFile.h>
#include <wolff/Iwff.h>
#include <wolff/VCDiff.h>

#include "Compression.h"
#include "FastFileInternal.h"

#include <algorithm>
#include <atomic>
#include <execution>
#include <future>
#include <filesystem>
#include <format>
#include <fstream>
#include <map>
#include <mutex>
#include <shared_mutex>

namespace wolff {

namespace
{
    constexpr size_t PatchHeaderSize = 0x38;
    constexpr size_t AuthSize = 0x8000;           // "IWffs100" chunk (and the first hash block)
    constexpr size_t HashBlock = 0x4000;
    constexpr uint32_t StreamMagic = 0x43574902;  // "\x02IWC"
    constexpr uint32_t SectionsSigned = 0x41464154; // "TAFA"
    constexpr uint32_t SectionsPlain = 0x46464154;  // "TAFF"
    constexpr size_t SignatureSize = 0x124;
    constexpr uint32_t SectionBlob = 0x7337dacf;  // u64 at 0: the bytes between the sections and the stream

    std::shared_mutex LayoutsLock;
    // by header version, in registration order
    std::map<uint32_t, std::vector<Iwff::Layout>>& Layouts()
    {
        static std::map<uint32_t, std::vector<Iwff::Layout>> Rows;
        return Rows;
    }

    bool LayoutReads(const Iwff::Layout& L, ByteView Head)
    {
        if (L.MagicAtHeaderEnd == nullptr)
            return true;
        return Head.size() >= L.HeaderSize + 8 && std::memcmp(Head.data() + L.HeaderSize, L.MagicAtHeaderEnd, 8) == 0;
    }

    // The layout reading the file whose first bytes are Head (its header version's first that matches)
    bool FindLayout(ByteView Head, Iwff::Layout& Out, std::string& Error)
    {
        const uint32_t Version = FastFileInternal::ReadU32(Head, 8);
        std::shared_lock<std::shared_mutex> Hold(LayoutsLock);
        const auto Found = Layouts().find(Version);
        if (Found == Layouts().end())
        {
            Error = std::format("no IWffa100 layout for header version {}", Version);
            return false;
        }
        for (const auto& L : Found->second)
            if (LayoutReads(L, Head))
            {
                Out = L;
                return true;
            }
        Error = std::format("no IWffa100 layout of header version {} matches this header", Version);
        return false;
    }

    // The first of the layout's Oodle libraries the context's provider has
    const OodleDecompressor* LoadOodle(const Iwff::Layout& L, const Context& Ctx, std::string& Error)
    {
        std::string Names;
        for (const char* Dll : L.OodleDlls)
        {
            std::string Unused;
            if (const OodleDecompressor* D = GetOodle(Ctx, Dll, L.Title, Unused)) return D;
            Names += Names.empty() ? "" : " or ";
            Names += Dll;
        }
        Error = OodleMissing(Names, L.Title);
        return nullptr;
    }

    // The stream starting at At with a 0x4000 hash hole after every Every bytes taken out
    std::vector<uint8_t> Unsplice(ByteView File, size_t At, uint64_t Every)
    {
        std::vector<uint8_t> Stream;
        Stream.reserve(File.size() > At ? File.size() - At : 0);
        for (uint64_t Logical = 0;;)
        {
            const auto Physical = At + Logical + (Logical / Every) * HashBlock;
            if (Physical >= File.size())
                break;
            const auto UntilHole = Every - Logical % Every;
            const auto Take = (size_t)std::min<uint64_t>(UntilHole, File.size() - Physical);
            Stream.insert(Stream.end(), File.data() + Physical, File.data() + Physical + Take);
            Logical += Take;
            if (Take < UntilHole)
                break;
        }
        return Stream;
    }

    // The stream whose "\x02IWC" is at At: "IWffs100" and its 0x8000 bytes when signed, {u32 zone
    // size, u32 flags (byte 7 the compressor)}, then blocks {u32 compressed, u32 size, u32 0} and
    // their bytes padded to 4 from the block's start (a patch's stream starts anywhere)
    bool DecodeStreamAt(ByteView File, size_t At, const Iwff::Layout& L,
                        ZoneBytes& Out, std::string& Error, const Context& Ctx)
    {
        if (At + 4 > File.size() || FastFileInternal::ReadU32(File, At) != StreamMagic)
        {
            Error = std::format("no stream at 0x{:x}", At);
            return false;
        }
        At += 4;
        const bool Secure = At + 8 <= File.size() && std::memcmp(File.data() + At, "IWffs100", 8) == 0;
        if (Secure)
            At += AuthSize;
        if (At + 8 > File.size())
        {
            Error = "the stream has no header";
            return false;
        }
        const uint64_t Declared = FastFileInternal::ReadU32(File, At);
        const uint8_t Compressor = File[At + 7];
        At += 8;
        // 1 stored, 5 LZ4 (Modern Warfare 2019's srv_ zones); the Oodle ones (Kraken 6/7,
        // Leviathan 0xc/0xd, Mermaid 0xe/0xf, Selkie 0x10/0x11) through the one Oodle entry point
        const bool Oodle = Compressor == 6 || Compressor == 7 || (Compressor >= 0xc && Compressor <= 0x11);
        if (!Oodle && Compressor != 1 && Compressor != 5)
        {
            Error = std::format("unknown compressor {}", Compressor);
            return false;
        }
        const OodleDecompressor* Decoder = nullptr;
        if (Oodle && (Decoder = LoadOodle(L, Ctx, Error)) == nullptr)
            return false;
        // the blocks' headers first, then the blocks decompressed side by side into the zone sized once
        struct Job
        {
            size_t At, OutAt;
            uint32_t Compressed, Size;
        };
        std::vector<Job> Jobs;
        size_t Total = 0;
        for (size_t Block = 0; Total < Declared; Block++)
        {
            if (Secure && (Block & 0x1ff) == 0x1ff)
                At += HashBlock;
            if (At + 12 > File.size())
            {
                Error = std::format("the stream ends at 0x{:x} with {} of {} bytes", At, Total, Declared);
                return false;
            }
            const auto Compressed = FastFileInternal::ReadU32(File, At);
            const auto Size = FastFileInternal::ReadU32(File, At + 4);
            At += 12;
            // No ratio check: a block of zeros is a few bytes (59 for 64 KB); Oodle stops at Size
            if (Compressed == 0 || Size == 0 || At + Compressed > File.size() || Total + Size > Declared)
            {
                Error = std::format("bad block at 0x{:x} ({} -> {} bytes)", At - 12, Compressed, Size);
                return false;
            }
            Jobs.push_back({ At, Total, Compressed, Size });
            Total += Size;
            At += (Compressed + 3) & ~(size_t)3;
        }
        Out.clear();
        Out.resize(Total);
        std::atomic<size_t> Failed{ SIZE_MAX };
        std::for_each(std::execution::par, Jobs.begin(), Jobs.end(), [&](const Job& J) {
            bool Done = false;
            if (Compressor == 1)
            {
                Done = J.Compressed == J.Size;
                if (Done)
                    std::memcpy(Out.data() + J.OutAt, File.data() + J.At, J.Size);
            }
            else if (Compressor == 5)
                Done = detail::DecompressLZ4Block((const int8_t*)File.data() + J.At, (int8_t*)Out.data() + J.OutAt,
                                                       (int32_t)J.Compressed, (int32_t)J.Size) == J.Size;
            else
                Done = Decoder->Decompress(File.data() + J.At, J.Compressed, Out.data() + J.OutAt, J.Size) == J.Size;
            if (!Done)
            {
                // the first block that failed
                size_t Was = Failed.load();
                const size_t Me = (size_t)(&J - Jobs.data());
                while (Me < Was && !Failed.compare_exchange_weak(Was, Me)) {}
            }
        });
        if (const size_t F = Failed.load(); F != SIZE_MAX)
        {
            Error = std::format("the block at 0x{:x} did not decompress", Jobs[F].At - 12);
            return false;
        }
        return true;
    }

    bool DecodeStream(ByteView File, size_t At, const Iwff::Layout& L,
                      ZoneBytes& Out, std::string& Error, const Context& Ctx)
    {
        if (L.HashEveryBytes == 0)
            return DecodeStreamAt(File, At, L, Out, Error, Ctx);
        return DecodeStreamAt(Unsplice(File, At, L.HashEveryBytes), 0, L, Out, Error, Ctx);
    }

    // The first "\x02IWC" at or after From
    size_t FindStream(ByteView File, size_t From)
    {
        for (size_t At = From; At + 4 <= File.size(); At++)
            if (FastFileInternal::ReadU32(File, At) == StreamMagic)
                return At;
        return std::string::npos;
    }

    // Where the stream of a file whose headers end at HeadersEnd starts, npos if none
    size_t StreamStart(ByteView File, size_t HeadersEnd, const Iwff::Layout& L,
                       bool IsPatch, std::string& Error)
    {
        if (!L.Sections)
            return HeadersEnd + L.AuthBeforeStream;
        size_t SectionsEnd = 0;
        uint64_t Blob = 0;
        if (!Iwff::SkipSections(File, HeadersEnd, SectionsEnd, Blob))
        {
            Error = IsPatch ? "patch: its sections do not parse" : "the header's sections do not parse";
            return std::string::npos;
        }
        if (!IsPatch)
        {
            // The stream's bytes (u32 0x14) end the file, after the blob
            const auto At = File.size() - std::min<size_t>(File.size(), FastFileInternal::ReadU32(File, 0x14));
            if (At == SectionsEnd + Blob && FastFileInternal::ReadU32(File, At) == StreamMagic)
                return At;
        }
        const auto At = FindStream(File, SectionsEnd);
        if (At == std::string::npos)
            Error = IsPatch ? "patch: no stream" : "no stream after the header";
        return At;
    }

    // A .fp read and its delta decoded (Empty: a patch of no bytes, the zone left as it is)
    struct PatchDelta
    {
        ZoneBytes Delta;
        uint64_t NewSize = 0;
        bool Empty = false;
    };
    bool ReadPatch(const std::string& PatchPath, ByteView BaseHeader, const Iwff::Layout& L, PatchDelta& Out,
                   std::string& Error, const Context& Ctx)
    {
        std::vector<uint8_t> Patch;
        if (!FastFileInternal::ReadWholeFile(PatchPath, Patch, Error))
            return false;
        if (Patch.size() < PatchHeaderSize + 2 * L.HeaderSize || std::memcmp(Patch.data(), "IWffd100", 8) != 0)
        {
            Error = "the .fp is not an IWffd100 patch";
            return false;
        }
        // A patch made against another build of the .ff would turn it into garbage
        if (std::memcmp(Patch.data() + PatchHeaderSize, BaseHeader.data(), L.HeaderSize) != 0)
        {
            Error = "the .fp patches another version of the .ff";
            return false;
        }
        Out.NewSize = FastFileInternal::ReadU64(Patch, PatchHeaderSize + L.HeaderSize + L.ZoneSizeAt);
        // A patch of no bytes leaves the zone as it is (its sizes all zero: boot.fp, ww_ui_mp.fp)
        Out.Empty = FastFileInternal::ReadU64(Patch, 0x30) == 0;
        if (Out.Empty) return true;
        const auto StreamAt = StreamStart(Patch, PatchHeaderSize + 2 * L.HeaderSize, L, true, Error);
        if (StreamAt == std::string::npos)
            return false;
        if (!DecodeStream(Patch, StreamAt, L, Out.Delta, Error, Ctx))
        {
            Error = "patch: " + Error;
            return false;
        }
        return true;
    }

    bool ApplyPatch(const PatchDelta& P, ZoneBytes& Zone, std::string& Error)
    {
        const uint64_t NewSize = P.NewSize;
        if (P.Empty)
        {
            if (NewSize != Zone.size())
            {
                Error = std::format("an empty patch, but the patched zone is {} bytes, not {}", NewSize, Zone.size());
                return false;
            }
            return true;
        }
        ZoneBytes Target;
        std::string VError;
        if (!VCDiff::Decode(Zone, P.Delta.data(), P.Delta.size(), Target, VError))
        {
            Error = "patch: VCDIFF: " + VError;
            return false;
        }
        if (Target.size() != NewSize)
        {
            Error = std::format("the patched zone is {} bytes, its header says {}", Target.size(), NewSize);
            return false;
        }
        Zone = std::move(Target);
        return true;
    }

    bool Decode(const std::string& FilePath, ByteView File, ZoneBytes& Zone, std::string& Error, const Context& Ctx)
    {
        if (File.size() < 12)
        {
            Error = "file is shorter than its header";
            return false;
        }
        Iwff::Layout L;
        if (!FindLayout(File, L, Error))
            return false;
        if (File.size() < L.HeaderSize + 12)
        {
            Error = "file is shorter than its header";
            return false;
        }
        if (L.XFileVersion != 0 && FastFileInternal::ReadU32(File, 0xc) != L.XFileVersion)
        {
            Error = std::format("not an xfile version {} header", L.XFileVersion);
            return false;
        }
        const auto StreamAt = StreamStart(File, L.HeaderSize, L, false, Error);
        if (StreamAt == std::string::npos)
            return false;
        // its .fp read and its delta decoded while the zone is
        auto PatchPath = std::filesystem::path(FilePath);
        PatchPath.replace_extension(".fp");
        std::error_code Ec;
        // an empty .fp is no patch: Modern Warfare 4's campaign install (sp26) ships 529 of its 597
        // .fp files empty, sp_frontend's among them, beside a whole .ff
        const bool Patched = std::filesystem::exists(PatchPath, Ec) && std::filesystem::file_size(PatchPath, Ec) > 0 && !Ec;
        PatchDelta Patch;
        std::string PatchError;
        std::future<bool> PatchRead;
        if (Patched)
            PatchRead = std::async(std::launch::async, [&] {
                return ReadPatch(PatchPath.string(), File.subspan(0, L.HeaderSize), L, Patch, PatchError, Ctx);
            });
        const bool Read = DecodeStream(File, StreamAt, L, Zone, Error, Ctx);
        const bool PatchOk = !Patched || PatchRead.get();
        if (!Read)
            return false;
        if (L.CheckZoneSize)
        {
            const auto Declared = FastFileInternal::ReadU64(File, L.ZoneSizeAt);
            if (Zone.size() != Declared)
            {
                Error = std::format("the zone is {} bytes, its header says {}", Zone.size(), Declared);
                return false;
            }
        }

        if (!Patched)
            return true;
        if (!PatchOk)
        {
            Error = PatchError;
            return false;
        }
        return ApplyPatch(Patch, Zone, Error);
    }
}

namespace Iwff
{
    void Register(const Layout& L)
    {
        {
            std::unique_lock<std::shared_mutex> Hold(LayoutsLock);
            auto& Rows = Layouts()[L.HeaderVersion];
            const auto Same = std::find_if(Rows.begin(), Rows.end(), [&](const Layout& R) { return R.HeaderSize == L.HeaderSize; });
            if (Same != Rows.end())
                *Same = L;
            else
                Rows.push_back(L);
        }
        RegisterFastFileContainer("IWffa100", L.HeaderVersion, Decode);
    }

    size_t HeaderSizeOf(ByteView Head)
    {
        wolff::RegisterBuiltins();
        if (Head.size() < 12 || std::memcmp(Head.data(), "IWffa100", 8) != 0)
            return 0;
        Layout L;
        std::string Unused;
        return FindLayout(Head, L, Unused) ? L.HeaderSize : 0;
    }

    size_t HeaderSizeOf(const std::string& FilePath)
    {
        std::ifstream In(std::filesystem::path(FilePath), std::ios::binary);
        std::vector<uint8_t> Head(0x200);
        In.read(reinterpret_cast<char*>(Head.data()), (std::streamsize)Head.size());
        Head.resize((size_t)In.gcount());
        return HeaderSizeOf(ByteView(Head.data(), Head.size()));
    }

    void RegisterBuiltins()
    {
        // Modern Warfare (2019), header version 11.
        // .ff: a 0x88-byte header (the zone size at 0x20), an authentication chunk ("IWffs100") of
        // 0x8000 bytes, then the stream: "\x02IWC", u32 zone size, u32 flags, then blocks of
        // { u32 compressed, u32 decompressed, u32 0 } + Oodle bytes padded to 4. A 0x4000-byte hash
        // block is spliced in after every 0x800000 bytes of stream (Infinite Warfare's spacing).
        // .fp: "IWffd100", a 0x38-byte header (the patch stream's size at 0x30), the base zone's
        // header, the patched zone's header, its own authentication chunk, then a stream of the same
        // shape whose content is VCDIFF with the whole base zone as source (2 MB target windows).
        {
            Layout L;
            L.HeaderVersion = 11;
            L.HeaderSize = 0x88;
            L.MagicAtHeaderEnd = "IWffs100";
            L.ZoneSizeAt = 0x20;
            L.AuthBeforeStream = 0x8000;
            L.HashEveryBytes = 0x800000;
            // The game ships oo2core_7_win64.dll; oo2core_8 decodes the same blocks
            L.OodleDlls = { "oo2core_8_win64.dll", "oo2core_7_win64.dll" };
            L.Title = "Modern Warfare blocks";
            Register(L);
        }
        // Vanguard (2021), header version 11 too: Modern Warfare 2019's container with a 0x98-byte
        // header (the zone size still at 0x20; xfile versions 0x13a8..0x140f at 0xc), "IWffs100" at
        // 0x98 and its 0x8000 bytes, the same stream (Oodle Kraken, a 0x4000-byte hash hole after
        // every 0x800000 stream bytes). Its .fp ("IWffd100" version 6): the 0x38-byte patch header,
        // the base and the patched 0x98-byte headers, then the same VCDIFF stream. Checked on the
        // Steam install (buildid 25235735) against a Python decoder: code_pre_gfx, code_post_gfx,
        // _tr zones and their .fp.
        {
            Layout L;
            L.HeaderVersion = 11;
            L.HeaderSize = 0x98;
            L.MagicAtHeaderEnd = "IWffs100";
            L.ZoneSizeAt = 0x20;
            L.CheckZoneSize = true;
            L.AuthBeforeStream = 0x8000;
            L.HashEveryBytes = 0x800000;
            L.Title = "Vanguard blocks";
            Register(L);
        }
        // Modern Warfare II (2022), header version 23: a 0xd8-byte header (zone size u64 at 0x30), no
        // sections: "\x02IWC" right after it, its 0x8000-byte "IWffs100" chunk, then Modern Warfare
        // III's blocks (a 0x4000-byte hash block before every 0x200th). Its .fp: the 0x38-byte patch
        // header, the base and the patched 0xd8-byte headers, then the same stream of VCDIFF. Checked
        // on the Steam install (app 3595230, buildid 23766496).
        {
            Layout L;
            L.HeaderVersion = 23;
            L.HeaderSize = 0xd8;
            L.ZoneSizeAt = 0x30;
            L.CheckZoneSize = true;
            L.Title = "Modern Warfare II blocks";
            Register(L);
        }
        // Modern Warfare III (2023), header version 24, and its .fp update patch: a 0xe0-byte header
        // (zone size at 0x38), a "TAFF" section list, "\x02IWC" and its 0x8000-byte "IWffs100" chunk,
        // then the blocks with a 0x4000-byte hash block before every 0x200th.
        {
            Layout L;
            L.HeaderVersion = 24;
            L.HeaderSize = 0xe0;
            L.ZoneSizeAt = 0x38;
            L.CheckZoneSize = true;
            L.Sections = true;
            L.Title = "Modern Warfare III blocks";
            Register(L);
        }
        // Header version 25: Black Ops 7 (cod25), and Black Ops 6 by the same version. The layout first
        // from atian-cod-tools' decompressor_iw.cpp, each field checked on the install's files: a 0xe0
        // header, "TAFA" sections and a blob, then the signed stream; the stream's bytes (u32 0x14) end
        // the file.
        {
            Layout L;
            L.HeaderVersion = 25;
            L.HeaderSize = 0xe0;
            L.ZoneSizeAt = 0x38;
            L.CheckZoneSize = true;
            L.XFileVersion = 1;
            L.Sections = true;
            Register(L);
        }
    }

    bool SkipSections(ByteView File, size_t At, size_t& End, uint64_t& BlobSize)
    {
        BlobSize = 0;
        if (At + 8 > File.size())
            return false;
        const auto Magic = FastFileInternal::ReadU32(File, At);
        if (Magic != SectionsSigned && Magic != SectionsPlain)
            return false;
        const auto Count = FastFileInternal::ReadU32(File, At + 4);
        At += 8;
        for (uint32_t i = 0; i < Count; i++)
        {
            if (At + 8 > File.size())
                return false;
            const auto Type = FastFileInternal::ReadU32(File, At);
            const auto Size = FastFileInternal::ReadU32(File, At + 4);
            if (At + 8 + Size > File.size())
                return false;
            if (Type == SectionBlob && Size >= 8)
                BlobSize = FastFileInternal::ReadU64(File, At + 8);
            At += 8 + Size;
        }
        if (Magic == SectionsSigned)
            At += SignatureSize;
        End = At;
        return End <= File.size();
    }

    bool ReadSections(const std::string& FilePath, size_t HeaderSize, uint32_t& Magic, std::vector<uint32_t>& Types)
    {
        Types.clear();
        std::ifstream In(std::filesystem::path(FilePath), std::ios::binary);
        std::vector<uint8_t> Head(0x2000);
        In.read(reinterpret_cast<char*>(Head.data()), (std::streamsize)Head.size());
        Head.resize((size_t)In.gcount());
        if (Head.size() < HeaderSize + 8 || std::memcmp(Head.data(), "IWffa100", 8) != 0)
            return false;
        size_t At = HeaderSize;
        Magic = FastFileInternal::ReadU32(Head, At);
        if (Magic != SectionsSigned && Magic != SectionsPlain)
            return false;
        const auto Count = FastFileInternal::ReadU32(Head, At + 4);
        At += 8;
        for (uint32_t i = 0; i < Count && At + 8 <= Head.size(); i++)
        {
            Types.push_back(FastFileInternal::ReadU32(Head, At));
            At += 8 + (size_t)FastFileInternal::ReadU32(Head, At + 4);
        }
        return true;
    }
}

}   // namespace wolff
