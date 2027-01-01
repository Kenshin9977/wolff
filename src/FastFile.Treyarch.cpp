// Treyarch containers: Black Ops 2's encrypted blocks, the chunked format Black Ops 3 and 4
// share, and their zone parser.

#include <wolff/FastFile.h>
#include <wolff/VCDiff.h>

#include "Compression.h"
#include "FastFileInternal.h"
#include "KeyFinders.h"
#include "MappedFile.h"
#include "Salsa20.h"

#include <algorithm>
#include <array>
#include <execution>
#include <fstream>
#include <future>
#include <filesystem>
#include <format>
#include <numeric>

#include <miniz/miniz.h>

#include <bcrypt.h>

namespace wolff {

using namespace FastFileInternal;

bool FastFileInternal::Sha1Windows(const uint8_t* Data, size_t Length, uint8_t* Digest)
{
    return BCRYPT_SUCCESS(BCryptHash(BCRYPT_SHA1_ALG_HANDLE, nullptr, 0, const_cast<PUCHAR>(Data), (ULONG)Length, Digest, 20));
}

bool FastFile::DecompressTreyarchT6(const std::string& FilePath, const FastFileInfo& Info, ZoneBytes& Zone, std::string& Error,
                                    const Context& Ctx)
{
    // Black Ops 2's stream key (GetKey: found in the install's exe)
    std::vector<uint8_t> T6Key;
    if (!GetKey(Ctx, keys::T6Salsa20, std::filesystem::path(FilePath), T6Key, Error))
        return false;
    if (T6Key.size() != T6KeySize)
    {
        Error = std::format("the key '{}' is {} bytes, not {}", keys::T6Salsa20, T6Key.size(), T6KeySize);
        return false;
    }

    std::vector<uint8_t> File;
    if (!ReadWholeFile(FilePath, File, Error))
    {
        return false;
    }

    // An unsigned zone ("TAffu100", OpenAssetTools' Linker's) has no auth header: the blocks follow
    // the magic and version, and the IV table is built from the file's name (OAT's zone name, the
    // file name without its extension)
    const bool Unsigned = Info.Magic == "TAffu100";
    const size_t HeaderSize = Unsigned ? 12 : T6HeaderSize;
    if (File.size() <= HeaderSize)
    {
        Error = "file is shorter than its header";
        return false;
    }

    // The name the IV table is built from is the one in the header, not the one on disk
    const auto* NameBytes = (const char*)File.data() + T6NameOffset;
    const std::string Name = Unsigned ? std::filesystem::path(FilePath).stem().string() : std::string(NameBytes, strnlen(NameBytes, T6NameSize));

    if (Name.empty())
    {
        Error = "the header carries no fast file name to build the key stream from";
        return false;
    }

    std::vector<uint8_t> Table(T6IVTableSize, 0);
    FillIVTable(Table.data(), Table.size(), Name);

    // where each block is: their sizes alone are in clear
    struct Ciphered
    {
        size_t Position = 0;
        size_t Size = 0;
    };
    std::vector<Ciphered> Blocks;
    size_t Position = HeaderSize;
    while (Position + sizeof(int32_t) <= File.size())
    {
        // The game reads the file through a 0x80000-byte buffer: a block size that would straddle
        // its end starts the next buffer instead, the bytes left before it are padding (OAT's
        // vanilla buffer; mp_downhill.ff is the install's one zone where it happens)
        if (Position % T6VanillaBuffer + sizeof(int32_t) > T6VanillaBuffer)
            Position += T6VanillaBuffer - Position % T6VanillaBuffer;
        if (Position + sizeof(int32_t) > File.size())
            break;
        int32_t Size = 0;
        std::memcpy(&Size, File.data() + Position, sizeof(Size));
        Position += sizeof(Size);

        // A zero size closes the list
        if (Size == 0)
        {
            break;
        }

        if (Size < 0 || Position + (size_t)Size > File.size())
        {
            Error = std::format("block {} declares {} bytes, which runs past the end of the file",
                (unsigned long long)Blocks.size(), Size);
            return false;
        }

        Blocks.push_back({ Position, (size_t)Size });
        Position += Size;
    }

    // The table is indexed by hash block first, then by stream
    const auto EntryFor = [](size_t Index, size_t Stream)
    {
        return (Index * T6Streams + Stream) * T6IVEntrySize;
    };

    // Blocks are handed to four streams in rotation, each with its own entries of the table and its
    // own place in it: the streams are decrypted side by side, in place, each in its order
    std::array<size_t, T6Streams> Streams{};
    std::iota(Streams.begin(), Streams.end(), (size_t)0);
    std::array<std::string, T6Streams> Undecrypted;
    std::for_each(std::execution::par, Streams.begin(), Streams.end(), [&](size_t Stream) {
        size_t HashIndex = 0;
        for (size_t N = Stream; N < Blocks.size(); N += T6Streams)
        {
            uint8_t* Block = File.data() + Blocks[N].Position;

            // The nonce is the first eight bytes of this stream's current hash block
            uint8_t Nonce[8] = {};
            std::memcpy(Nonce, Table.data() + EntryFor(HashIndex, Stream), sizeof(Nonce));

            uint8_t Key[T6KeySize];
            std::memcpy(Key, T6Key.data(), sizeof(Key));

            if (detail::s20_crypt(Key, detail::S20_KEYLEN_256, Nonce, 0, Block, (uint32_t)Blocks[N].Size) != detail::S20_SUCCESS)
            {
                Undecrypted[Stream] = std::format("could not decrypt block {}", (unsigned long long)N);
                return;
            }

            // The digest is of the still-compressed cipher output. The stream then moves to its
            // NEXT hash block and XORs the digest into that one (not the one just used) - getting
            // either wrong desyncs at the fifth block, the first to read a block feedback touched.
            uint8_t Digest[T6IVEntrySize] = {};
            Sha1Raw(Block, Blocks[N].Size, Digest);

            HashIndex = (HashIndex + 1) % T6HashBlockCount;

            auto* Next = Table.data() + EntryFor(HashIndex, Stream);

            for (size_t i = 0; i < sizeof(Digest); i++)
            {
                Next[i] ^= Digest[i];
            }
        }
    });
    for (const std::string& Why : Undecrypted)
        if (!Why.empty())
        {
            Error = Why;
            return false;
        }

    // What comes out is deflate compressed, how large nobody says: a run of blocks at a time inflated
    // side by side, each run into its own bytes, then put one after the other
    struct Run
    {
        size_t First = 0;
        size_t At = 0;
        std::vector<uint8_t> Bytes;
        std::string Error;
    };
    constexpr size_t RunBlocks = 128;
    std::vector<Run> Runs((Blocks.size() + RunBlocks - 1) / RunBlocks);
    for (size_t K = 0; K < Runs.size(); K++) Runs[K].First = K * RunBlocks;
    std::for_each(std::execution::par, Runs.begin(), Runs.end(), [&](Run& Each) {
        for (size_t N = Each.First; N < std::min(Each.First + RunBlocks, Blocks.size()); N++)
        {
            const uint8_t* Block = File.data() + Blocks[N].Position;
            const size_t Size = Blocks[N].Size;
            std::string Why;
            if (InflateAppend(ByteView(Block, Size), Each.Bytes, Why, true)) continue;
            Each.Error = std::format("block at 0x{:x} did not inflate after decryption ({}), first bytes {:02X} {:02X} {:02X} {:02X}",
                (unsigned long long)(Blocks[N].Position - sizeof(int32_t)), Why.c_str(),
                Block[0], Size > 1 ? Block[1] : 0, Size > 2 ? Block[2] : 0, Size > 3 ? Block[3] : 0);
            return;
        }
    });
    size_t Total = Zone.size();
    for (Run& Each : Runs)
    {
        if (!Each.Error.empty())
        {
            Error = Each.Error;
            return false;
        }
        Each.At = Total;
        Total += Each.Bytes.size();
    }
    Zone.resize(Total);
    std::for_each(std::execution::par, Runs.begin(), Runs.end(), [&](Run& Each) {
        if (!Each.Bytes.empty()) std::memcpy(Zone.data() + Each.At, Each.Bytes.data(), Each.Bytes.size());
        Each.Bytes = {};
    });

    if (Zone.empty())
    {
        Error = "no blocks were decompressed";
        return false;
    }

    return true;
}

namespace
{
    // The blocks of a Treyarch fast file (Black Ops 3 and 4) from HeaderBytes on, each introduced
    // by a TreyarchBlockHeader, stored or compressed as Info says, appended to Zone. The headers
    // are read first, then the blocks decompress side by side.
    bool ReadTreyarchBlocks(ByteView File, size_t HeaderBytes, const FastFileInfo& Info, ZoneBytes& Zone,
                            std::string& Error, const OodleDecompressor* Oodle = nullptr)
    {
        const bool IsLZ4 = Info.Compression == FastFileCompression::LZ4 ||
                           Info.Compression == FastFileCompression::LZ4HighCompression;
        const bool IsNone = Info.Compression == FastFileCompression::None;
        const bool IsOodle = Info.Compression == FastFileCompression::OodleKraken ||
                             Info.Compression == FastFileCompression::OodleMermaid ||
                             Info.Compression == FastFileCompression::OodleSelkie ||
                             Info.Compression == FastFileCompression::OodleLZNA;

        if (File.size() <= HeaderBytes)
        {
            Error = "file is shorter than its header";
            return false;
        }

        struct Job
        {
            TreyarchBlockHeader Block;
            const uint8_t* Data;
            size_t ZoneOffset;
        };
        std::vector<Job> Jobs;
        size_t ZoneSize = Zone.size();
        size_t Position = HeaderBytes;

        while (Position + sizeof(TreyarchBlockHeader) <= File.size())
        {
            TreyarchBlockHeader Block = {};
            std::memcpy(&Block, File.data() + Position, sizeof(Block));

            // Each block records where it starts, which is a cheap way to notice we have
            // drifted out of step rather than decompressing rubbish
            if (Block.Offset != Position)
            {
                Error = std::format("block at 0x{:x} claims to be at 0x{:x}",
                    (unsigned long long)Position, Block.Offset);
                return false;
            }

            Position += sizeof(TreyarchBlockHeader);

            // An empty block is padding up to the next alignment boundary
            if (Block.UncompressedSize == 0)
            {
                const auto Aligned = ((Position + TreyarchBlockAlignment - 1) / TreyarchBlockAlignment) * TreyarchBlockAlignment;
                if (Aligned >= File.size())
                {
                    break;
                }
                Position = (size_t)Aligned;
                continue;
            }

            // the bytes the block is read from (all of them when stored) lie within the file
            const uint64_t Stored = IsNone ? Block.UncompressedSize : Block.CompressedSize;
            if (Position + Block.AlignedSize > File.size() || Position + Stored > File.size())
            {
                Error = std::format("block at 0x{:x} runs past the end of the file", Block.Offset);
                return false;
            }
            if (!IsNone && !(IsOodle ? OodleInflatesWithin(Block.UncompressedSize, Block.CompressedSize)
                                     : InflatesWithin(Block.UncompressedSize, Block.CompressedSize)))
            {
                Error = std::format("block at 0x{:x} claims {} bytes from {}", Block.Offset, Block.UncompressedSize, Block.CompressedSize);
                return false;
            }

            Jobs.push_back({ Block, File.data() + Position, ZoneSize });
            ZoneSize += Block.UncompressedSize;
            Position += Block.AlignedSize;

            // The header tells us how big the zone is, so stop rather than run off the end
            if (Info.DeclaredZoneSize > 0 && ZoneSize >= Info.DeclaredZoneSize)
            {
                break;
            }
        }

        if (Jobs.empty())
        {
            Error = "no blocks were decompressed";
            return false;
        }
        Zone.resize(ZoneSize);

        // "" when the block decompresses, else what went wrong
        std::vector<std::string> Failed(Jobs.size());
        std::for_each(std::execution::par, Jobs.begin(), Jobs.end(), [&](const Job& J) {
            const TreyarchBlockHeader& Block = J.Block;
            uint8_t* Out = Zone.data() + J.ZoneOffset;
            std::string& Why = Failed[&J - Jobs.data()];
            if (IsNone)
            {
                std::memcpy(Out, J.Data, Block.UncompressedSize);
            }
            else if (IsLZ4)
            {
                const auto Produced = detail::DecompressLZ4Block(
                    (const int8_t*)J.Data, (int8_t*)Out,
                    (int32_t)Block.CompressedSize, (int32_t)Block.UncompressedSize);

                if (Produced != Block.UncompressedSize)
                {
                    Why = std::format("block at 0x{:x} gave {} bytes instead of {}",
                        Block.Offset, Produced, Block.UncompressedSize);
                }
            }
            else if (IsOodle)
            {
                const auto Produced = Oodle != nullptr ? Oodle->Decompress(J.Data, Block.CompressedSize, Out, Block.UncompressedSize) : 0;

                if (Produced != Block.UncompressedSize)
                {
                    Why = std::format("block at 0x{:x} gave {} bytes instead of {}",
                        Block.Offset, (unsigned long long)Produced, Block.UncompressedSize);
                }
            }
            else
            {
                // The blocks carry a normal zlib header, they just declare a smaller window
                // than usual (acts' own T8 decompressor does it through plain uncompress2())
                size_t Produced = 0;
                const libdeflate_result Result = libdeflate_zlib_decompress(detail::Inflater(), J.Data, Block.CompressedSize, Out, Block.UncompressedSize, &Produced);

                if (Result != LIBDEFLATE_SUCCESS || Produced != Block.UncompressedSize)
                {
                    Why = std::format("block at 0x{:x} failed to inflate ({}, {} of {} bytes)",
                        Block.Offset, (int)Result, (unsigned long long)Produced, Block.UncompressedSize);
                }
            }
        });
        for (const std::string& Why : Failed)
            if (!Why.empty())
            {
                Error = Why;
                return false;
            }

        return true;
    }
}

bool FastFile::DecompressTreyarch(const std::string& FilePath, const FastFileInfo& Info, ZoneBytes& Zone, std::string& Error)
{
    if (Info.Encrypted)
    {
        // Decrypting needs the per fast file AES key, which we do not have
        Error = "the fast file is encrypted";
        return false;
    }

    const bool IsZLib = Info.Compression == FastFileCompression::ZLib ||
                        Info.Compression == FastFileCompression::ZLibHighCompression;
    const bool IsLZ4 = Info.Compression == FastFileCompression::LZ4 ||
                       Info.Compression == FastFileCompression::LZ4HighCompression;
    const bool IsNone = Info.Compression == FastFileCompression::None;

    if (!IsZLib && !IsLZ4 && !IsNone)
    {
        Error = std::format("block compression {} is not supported yet", (uint32_t)Info.Compression);
        return false;
    }

    // Blocks reference absolute positions, so the whole file is easiest to work from
    std::vector<uint8_t> File;
    if (!ReadWholeFile(FilePath, File, Error))
    {
        return false;
    }

    return ReadTreyarchBlocks(File, (Info.Version > TreyarchAlphaVersion) ? TreyarchHeaderSize : TreyarchHeaderAlpha, Info, Zone, Error);
}

// A Black Ops 4 .fd is a patch on the .ff of the same name: its own header (0x840), a copy of
// the .ff's header (0x840), a 0x28-byte patch header whose first u64 is where the zlib data
// starts, then zlib'd VCDIFF whose source is the whole decompressed .ff zone. The result is the
// zone the game's loader reads.
static bool ApplyBo4Patch(const std::string& FilePath, ZoneBytes& Zone, std::string& Error, const Context& Ctx)
{
    // mapped, not read first: the delta inflates as its pages come in
    detail::MappedFile File;
    if (!File.Open(std::filesystem::path(FilePath)))
    {
        Error = "could not open the patch";
        return false;
    }
    constexpr size_t PatchHeader = 0x1080;
    if (File.size() < PatchHeader + 0x28)
    {
        Error = "the patch is shorter than its headers";
        return false;
    }
    uint64_t DataStart = 0;
    std::memcpy(&DataStart, File.data() + PatchHeader, 8);
    if (DataStart < PatchHeader + 0x28 || DataStart >= File.size())
    {
        Error = std::format("the patch data offset 0x{:x} is out of range", (unsigned long long)DataStart);
        return false;
    }

    // the source: the .ff of the same name, next to the .fd
    std::filesystem::path SourcePath(FilePath);
    SourcePath.replace_extension(".ff");
    if (!std::filesystem::exists(SourcePath))
    {
        Error = "the patch needs its base fast file next to it: " + SourcePath.string();
        return false;
    }
    // the delta inflates while the base decompresses
    ZoneBytes Delta;
    std::string DeltaError;
    auto Inflated = std::async(std::launch::async, [&] {
        return FastFileInternal::InflateZLibStreams(File.data() + DataStart, File.size() - (size_t)DataStart, Delta, DeltaError);
    });
    ZoneBytes Source;
    std::string SourceError;
    const bool SourceRead = FastFile::Decompress(SourcePath.string(), Source, SourceError, Ctx);
    if (!Inflated.get())
    {
        Error = DeltaError;
        return false;
    }
    if (!SourceRead)
    {
        Error = "the base fast file did not decompress: " + SourceError;
        return false;
    }

    std::string VCDiffError;
    if (!VCDiff::Decode(Source, Delta.data(), Delta.size(), Zone, VCDiffError))
    {
        Error = "VCDIFF decode failed: " + VCDiffError;
        return false;
    }
    return true;
}

bool FastFileInternal::InflateZLibStreams(const uint8_t* Data, const size_t Size, ZoneBytes& Delta, std::string& Error)
{
    size_t In = 0;
    while (In < Size && Data[In] == 0x78)
    {
        size_t Used = 0;
        std::string Why;
        if (!InflateInPlace(ByteView(Data + In, Size - In), Delta, Why, &Used))
        {
            Error = std::format("the patch failed to inflate ({}) at 0x{:x}", Why, (unsigned long long)In);
            return false;
        }
        In += Used;
    }
    return true;
}

// Walks the block list of a Black Ops 4 (T8) fast file. Same outer shape as
// DecompressTreyarch's Black Ops 3 container, different fixed header, Oodle joining zlib/LZ4/none.
bool FastFile::DecompressTreyarchT8(const std::string& FilePath, const FastFileInfo& Info, ZoneBytes& Zone, std::string& Error,
                                    const Context& Ctx)
{
    if (Info.Encrypted)
    {
        // Deliberately not implemented: acts' per-zone AES-256 keys (data/keys/keys_aes.csv, mostly
        // *_ffotd_*) are an external filename-keyed table that appears nowhere in the game's files, and
        // this fork's policy is that a decryption key must be recoverable from the game's own files
        // (see Bo3MovieDecrypt.cpp for the pattern that IS allowed).
        Error = "the fast file is encrypted (Black Ops 4 zone AES keys are not recoverable from "
                "the game's own files)";
        return false;
    }

    const bool IsZLib = Info.Compression == FastFileCompression::ZLib ||
                        Info.Compression == FastFileCompression::ZLibHighCompression;
    const bool IsLZ4 = Info.Compression == FastFileCompression::LZ4 ||
                       Info.Compression == FastFileCompression::LZ4HighCompression;
    const bool IsNone = Info.Compression == FastFileCompression::None;
    const bool IsOodle = Info.Compression == FastFileCompression::OodleKraken ||
                         Info.Compression == FastFileCompression::OodleMermaid ||
                         Info.Compression == FastFileCompression::OodleSelkie ||
                         Info.Compression == FastFileCompression::OodleLZNA;
    const bool IsBDeltaZLib = Info.Compression == FastFileCompression::BDeltaZLib;

    if (!IsZLib && !IsLZ4 && !IsNone && !IsOodle && !IsBDeltaZLib)
    {
        Error = std::format("block compression {} is not supported yet", (uint32_t)Info.Compression);
        return false;
    }

    if (IsBDeltaZLib)
    {
        return ApplyBo4Patch(FilePath, Zone, Error, Ctx);
    }

    // The game's own Oodle (oo2core_6_win64.dll), from the context's provider. Asked each time:
    // the game's folder may be known only later.
    const OodleDecompressor* Oodle = nullptr;
    if (IsOodle && (Oodle = GetOodle(Ctx, "oo2core_6_win64.dll", "Black Ops 4's fast files", Error)) == nullptr)
        return false;

    std::vector<uint8_t> File;
    if (!ReadWholeFile(FilePath, File, Error))
    {
        return false;
    }

    return ReadTreyarchBlocks(File, (Info.Version == BO4DevVersion) ? BO4DevHeaderSize : BO4RetailHeaderSize, Info, Zone, Error, Oodle);
}

bool FastFile::ParseTreyarchZone(ByteView Zone, ZoneInfo& Out, std::string& Error)
{
    Out = {};
    Error.clear();

    // Where the per string pointer slots begin
    constexpr size_t PointerArrayOffset = 0x30;

    if (Zone.size() < PointerArrayOffset)
    {
        Error = "zone is too small to hold a header";
        return false;
    }

    uint32_t Count = 0;
    std::memcpy(&Count, Zone.data(), sizeof(Count));

    // A count large enough to run past the zone means we misread the header rather than
    // that the zone really holds that many strings
    const auto TableOffset = PointerArrayOffset + (uint64_t)Count * 8;

    // Equal is fine: a zone holding neither strings nor assets is all header and nothing
    // else, which several of the small patch fast files genuinely are.
    if (TableOffset > Zone.size())
    {
        Error = std::format("string count {} puts the table at 0x{:x}, past the end of a {} byte zone",
            Count, (unsigned long long)TableOffset, (unsigned long long)Zone.size());
        return false;
    }

    Out.StringCount = Count;
    Out.StringTableOffset = TableOffset;
    Out.Strings.reserve(Count);

    size_t Position = (size_t)TableOffset;

    // A slot only has a string behind it when the engine was told to fill it in from the
    // stream - reading one for every slot regardless walks off the string data and into
    // the asset list.
    if (!ReadInlineStrings(Zone, PointerArrayOffset, 8, Count, FollowsInline, Position, Out, Error))
    {
        return false;
    }

    // The asset list follows the strings. Its length is stated in the header rather than
    // having to be guessed at, which is what makes this a parse rather than a scan.
    uint32_t AssetCount = 0;
    std::memcpy(&AssetCount, Zone.data() + AssetCountOffset, sizeof(AssetCount));

    Out.AssetCount = AssetCount;
    Out.AssetListOffset = Position;

    if (Position + (uint64_t)AssetCount * sizeof(ZoneAssetEntry) > Zone.size())
    {
        Error = std::format("asset count {} needs 0x{:x} bytes at 0x{:x}, past the end of a {} byte zone",
            AssetCount, (unsigned long long)((uint64_t)AssetCount * sizeof(ZoneAssetEntry)),
            (unsigned long long)Position, (unsigned long long)Zone.size());
        return false;
    }

    Out.Assets.reserve(AssetCount);

    for (uint32_t i = 0; i < AssetCount; i++)
    {
        ZoneAssetEntry Entry = {};
        std::memcpy(&Entry, Zone.data() + Position + (size_t)i * sizeof(Entry), sizeof(Entry));

        // Every entry is a type and a pointer the engine fixes up: either the follows-inline
        // marker, or a block+offset packed together - anything else is not an asset list.
        const auto Block = (uint32_t)(Entry.Header >> BlockPointerShift);

        if (Entry.Padding != 0 || (Entry.Header != FollowsInline && Block > MaxXFileBlock))
        {
            Error = std::format("asset {} of {} has type {} and pointer 0x{:x}, which is not an asset entry",
                i, AssetCount, Entry.Type, (unsigned long long)Entry.Header);
            return false;
        }

        ZoneAsset Asset;
        Asset.Type = Entry.Type;
        Asset.Inline = Entry.Header == FollowsInline;
        Asset.Block = Asset.Inline ? 0 : Block;
        Out.Assets.push_back(Asset);
    }

    return true;
}

// A Black Ops 2 key checked against a real file: the first block (stream 0, the IV table's first
// entry) decrypts to a raw deflate start that inflates
bool FastFileInternal::T6KeyOpens(const uint8_t* Key, size_t KeySize, const std::filesystem::path& Path)
{
    if (KeySize != T6KeySize) return false;
    std::ifstream F(Path, std::ios::binary);
    std::vector<uint8_t> Head(T6HeaderSize + 4);
    if (!F.read(reinterpret_cast<char*>(Head.data()), (std::streamsize)Head.size()) || std::memcmp(Head.data(), "TAff0100", 8) != 0)
        return false;
    const auto* NameBytes = (const char*)Head.data() + T6NameOffset;
    const std::string Name(NameBytes, strnlen(NameBytes, T6NameSize));
    int32_t Size = 0;
    std::memcpy(&Size, Head.data() + T6HeaderSize, 4);
    if (Name.empty() || Size <= 0) return false;
    std::vector<uint8_t> Block((size_t)std::min(Size, 0x10000));
    if (!F.read(reinterpret_cast<char*>(Block.data()), (std::streamsize)Block.size())) return false;
    std::vector<uint8_t> Table(T6IVEntrySize * T6Streams, 0);
    FillIVTable(Table.data(), Table.size(), Name);
    uint8_t K[T6KeySize], Nonce[8];
    std::memcpy(K, Key, T6KeySize);
    std::memcpy(Nonce, Table.data(), 8);
    if (detail::s20_crypt(K, detail::S20_KEYLEN_256, Nonce, 0, Block.data(), (uint32_t)Block.size()) != detail::S20_SUCCESS) return false;
    std::vector<uint8_t> Out(0x40000);
    mz_stream Z = {};
    if (mz_inflateInit2(&Z, -MZ_DEFAULT_WINDOW_BITS) != MZ_OK) return false;
    Z.next_in = Block.data();
    Z.avail_in = (unsigned)Block.size();
    Z.next_out = Out.data();
    Z.avail_out = (unsigned)Out.size();
    const int R = mz_inflate(&Z, MZ_SYNC_FLUSH);
    const bool Ok = (R == MZ_OK || R == MZ_STREAM_END || R == MZ_BUF_ERROR) && Z.total_out > 0;
    mz_inflateEnd(&Z);
    return Ok;
}

}   // namespace wolff
