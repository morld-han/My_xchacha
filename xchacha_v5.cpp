// XCH2 file encryptor / decryptor for Windows (libsodium).
//
// v5: behavioural fixes and hardening derived from xchacha_v4_1.cpp.
// The XCH2 container format, the Argon2id parameters and the Secretstream
// usage are unchanged, so files written by v4.1 remain readable and v4.1 can
// still read files written here. See CHANGES.md in this directory for the
// first review, and SECURITY-FIXES.md for the orphan-cleanup ownership checks,
// the short-read handling and the Unicode backspace fix. The container format,
// Argon2id parameters, AAD and record semantics are unchanged.

#include <sodium.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#include <sddl.h>
#include <aclapi.h>

namespace fs = std::filesystem;

static constexpr size_t BLOCK_SIZE = 1024 * 1024;

static constexpr size_t SALT_SIZE =
    crypto_pwhash_SALTBYTES;

static constexpr size_t STREAM_HEADER_SIZE =
    crypto_secretstream_xchacha20poly1305_HEADERBYTES;

static constexpr size_t TAG_SIZE =
    crypto_secretstream_xchacha20poly1305_ABYTES;

static constexpr size_t FILE_HEADER_SIZE =
    4 + SALT_SIZE + STREAM_HEADER_SIZE;

static constexpr size_t MAX_CIPHER_SIZE =
    BLOCK_SIZE + TAG_SIZE;

static constexpr size_t AAD_SIZE =
    FILE_HEADER_SIZE + 4;

// Console password entry is capped at this many UTF-16 code units.
static constexpr size_t MAX_PASSWORD_UNITS = 4094;

using Byte = unsigned char;

using FileHeader = std::array<Byte, FILE_HEADER_SIZE>;
using Aad = std::array<Byte, AAD_SIZE>;

static std::string win32_error(const char* what, DWORD code) {
    return std::string(what) + " (Win32 error " + std::to_string(code) + ")";
}

// Sensitive allocations live in libsodium-managed memory. sodium_malloc()
// adds guard regions and zeroes the block; we additionally require
// sodium_mlock() to succeed, so this build fails closed if locking is
// unavailable.
class SecureMemory {
    Byte* ptr_ = nullptr;
    size_t size_ = 0;

public:
    SecureMemory() = default;

    explicit SecureMemory(size_t size) {
        allocate(size);
    }

    void allocate(size_t size) {
        if (ptr_ || size == 0)
            throw std::runtime_error("Invalid secure-memory allocation");

        ptr_ = static_cast<Byte*>(sodium_malloc(size));
        if (!ptr_)
            throw std::runtime_error("Secure-memory allocation failed");

        size_ = size;
        if (sodium_mlock(ptr_, size_) != 0) {
            sodium_free(ptr_);
            ptr_ = nullptr;
            size_ = 0;
            throw std::runtime_error(
                "Cannot lock sensitive memory; refusing to continue");
        }
        sodium_memzero(ptr_, size_);
    }

    SecureMemory(const SecureMemory&) = delete;
    SecureMemory& operator=(const SecureMemory&) = delete;

    SecureMemory(SecureMemory&& other) noexcept
        : ptr_(other.ptr_), size_(other.size_) {
        other.ptr_ = nullptr;
        other.size_ = 0;
    }

    SecureMemory& operator=(SecureMemory&& other) noexcept {
        if (this != &other) {
            release();
            ptr_ = other.ptr_;
            size_ = other.size_;
            other.ptr_ = nullptr;
            other.size_ = 0;
        }
        return *this;
    }

    ~SecureMemory() {
        release();
    }

    void release() noexcept {
        if (ptr_) {
            sodium_memzero(ptr_, size_);
            // sodium_free() also unlocks memory allocated by sodium_malloc().
            sodium_free(ptr_);
            ptr_ = nullptr;
            size_ = 0;
        }
    }

    Byte* data() noexcept { return ptr_; }
    const Byte* data() const noexcept { return ptr_; }
    size_t size() const noexcept { return size_; }
};

// The password is kept only in its UTF-8 form. The UTF-16 buffer needed by
// the console read is released as soon as the conversion has succeeded.
class SecurePassword {
    SecureMemory utf8_;
    size_t size_ = 0;

public:
    SecurePassword() = default;

    SecurePassword(SecureMemory&& utf8, size_t size)
        : utf8_(std::move(utf8)), size_(size) {}

    SecurePassword(const SecurePassword&) = delete;
    SecurePassword& operator=(const SecurePassword&) = delete;
    SecurePassword(SecurePassword&&) noexcept = default;
    SecurePassword& operator=(SecurePassword&&) noexcept = default;

    const Byte* data() const noexcept { return utf8_.data(); }
    size_t size() const noexcept { return size_; }

    void clear() noexcept {
        // Clear and release the password as soon as it is no longer needed.
        utf8_.release();
        size_ = 0;
    }
};

static bool passwords_equal(
    const SecurePassword& a,
    const SecurePassword& b
) {
    if (a.size() != b.size() || a.size() == 0)
        return false;
    return sodium_memcmp(a.data(), b.data(), a.size()) == 0;
}

struct SodiumKey {
    SecureMemory memory;

    SodiumKey()
        : memory(crypto_secretstream_xchacha20poly1305_KEYBYTES) {}

    Byte* data() noexcept { return memory.data(); }
    const Byte* data() const noexcept { return memory.data(); }
    size_t size() const noexcept { return memory.size(); }

    // Drop the key as soon as the stream state owns its own copy.
    void release() noexcept { memory.release(); }
};

using StreamState = crypto_secretstream_xchacha20poly1305_state;

class SecureStreamState {
    SecureMemory memory_;

public:
    // SecureMemory::allocate() already zeroes the block.
    SecureStreamState() : memory_(sizeof(StreamState)) {}

    StreamState* get() noexcept {
        return reinterpret_cast<StreamState*>(memory_.data());
    }
};

// Plaintext buffers are wiped before their heap storage is released. They are
// deliberately not locked: about 3 MiB of VirtualLock would exceed the default
// minimum working set, and the fail-closed mlock policy would then refuse every
// run unless the process raised its quota first.
class PlainBuffer {
    std::vector<Byte> bytes_;

public:
    explicit PlainBuffer(size_t size) : bytes_(size) {}
    ~PlainBuffer() { wipe(); }

    PlainBuffer(const PlainBuffer&) = delete;
    PlainBuffer& operator=(const PlainBuffer&) = delete;
    PlainBuffer(PlainBuffer&&) = delete;
    PlainBuffer& operator=(PlainBuffer&&) = delete;

    Byte* data() noexcept { return bytes_.data(); }
    size_t size() const noexcept { return bytes_.size(); }
    void swap(PlainBuffer& other) noexcept { bytes_.swap(other.bytes_); }

    void wipe() noexcept {
        if (!bytes_.empty())
            sodium_memzero(bytes_.data(), bytes_.size());
    }
};

// Fills `size` bytes unless the raw reader reports end of file. A successful
// short read is *not* end of file: only a zero-byte result is. The raw reader
// returns the byte count, returns 0 at EOF and throws on error.
//
// This is a template so the short-read behaviour can be unit tested with a
// fake reader (tests/test_core.cpp, T7) as well as against a real file.
template <typename RawRead>
static size_t read_full(RawRead& raw_read, Byte* data, size_t size) {
    size_t total = 0;
    while (total < size) {
        const size_t got = raw_read(data + total, size - total);
        if (got == 0)
            break; // genuine end of file, not a short read
        total += got;
    }
    return total;
}

// Read-only input backed by a Win32 handle. Opening with FILE_SHARE_READ only
// (instead of std::ifstream's permissive sharing) keeps another process from
// modifying the input while it is being encrypted, and gives precise Win32
// error codes. End of file is decided in exactly one place: a read that
// returns zero bytes.
class InputFile {
    HANDLE handle_ = INVALID_HANDLE_VALUE;

public:
    explicit InputFile(const fs::path& path) {
        handle_ = CreateFileW(
            path.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            nullptr);
        if (handle_ == INVALID_HANDLE_VALUE) {
            throw std::runtime_error(
                win32_error("Cannot open input file", GetLastError()));
        }
    }

    ~InputFile() {
        if (handle_ != INVALID_HANDLE_VALUE)
            CloseHandle(handle_);
    }

    InputFile(const InputFile&) = delete;
    InputFile& operator=(const InputFile&) = delete;

    // Reads up to `size` bytes and returns how many were read. Fewer than
    // `size` bytes are returned only after a zero-byte read; a short but
    // successful ReadFile is retried instead of being mistaken for EOF.
    size_t read_some(Byte* data, size_t size) {
        auto raw_read = [this](Byte* out, size_t want) -> size_t {
            const DWORD part = static_cast<DWORD>(
                (std::min)(want, static_cast<size_t>(1) << 20));
            DWORD got = 0;
            if (!ReadFile(handle_, out, part, &got, nullptr)) {
                const DWORD err = GetLastError();
                if (err == ERROR_HANDLE_EOF)
                    return 0;
                throw std::runtime_error(
                    win32_error("Input file read error", err));
            }
            return static_cast<size_t>(got);
        };
        return read_full(raw_read, data, size);
    }

    void read_exact(Byte* data, size_t size, const char* what) {
        const size_t got = read_some(data, size);
        if (got != size) {
            throw std::runtime_error(
                std::string("Unexpected end of file while reading ") + what +
                " (expected " + std::to_string(size) + " bytes, got " +
                std::to_string(got) + ")");
        }
    }
};

static fs::path output_directory(const fs::path& output) {
    fs::path parent = output.parent_path();
    if (parent.empty())
        parent = fs::current_path();
    return parent;
}

// Windows-only secure staging file.
// - unpredictable name in the destination directory
// - CREATE_NEW + a protected DACL
// - exclusive sharing while the file is open
// - delete-pending from creation, so closing the last handle after a crash
//   removes it; commit clears delete-pending and renames by HANDLE
// - orphan cleanup is also performed at startup.
struct TempFile {
    fs::path path;
    HANDLE handle = INVALID_HANDLE_VALUE;
    bool committed = false;

    static constexpr const wchar_t* PREFIX = L".xch2-tmp-";

    static std::wstring random_suffix() {
        std::array<Byte, 16> random{};
        randombytes_buf(random.data(), random.size());
        static constexpr wchar_t HEX[] = L"0123456789abcdef";
        std::wstring out;
        out.reserve(random.size() * 2);
        for (Byte b : random) {
            out.push_back(HEX[b >> 4]);
            out.push_back(HEX[b & 0x0f]);
        }
        sodium_memzero(random.data(), random.size());
        return out;
    }

    static void set_delete_disposition(HANDLE h, bool remove) {
        FILE_DISPOSITION_INFO info{};
        info.DeleteFile = remove ? TRUE : FALSE;
        if (!SetFileInformationByHandle(
                h, FileDispositionInfo, &info, sizeof(info))) {
            throw std::runtime_error(
                "Cannot update temporary-file delete disposition (Win32 error " +
                std::to_string(GetLastError()) + ")");
        }
    }

    explicit TempFile(const fs::path& output) {
        const fs::path parent = output_directory(output);

        // The DACL grants full access only to SYSTEM and the file owner.
        // The owner is the account creating this file.
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:P(A;;FA;;;SY)(A;;FA;;;OW)",
                SDDL_REVISION_1, &sd, nullptr)) {
            throw std::runtime_error(
                "Cannot create temporary-file security descriptor (Win32 error " +
                std::to_string(GetLastError()) + ")");
        }

        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = FALSE;

        try {
            // CREATE_NEW is atomic: an existing path is never opened or truncated.
            for (int attempt = 0; attempt < 32; ++attempt) {
                path = parent / (std::wstring(PREFIX) + random_suffix() + L".tmp");
                handle = CreateFileW(
                    path.c_str(),
                    GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES,
                    0,                  // no other process can open/replace it
                    &sa,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_TEMPORARY |
                        FILE_FLAG_OPEN_REPARSE_POINT,
                    nullptr);

                if (handle != INVALID_HANDLE_VALUE)
                    break;

                const DWORD err = GetLastError();
                if (err != ERROR_FILE_EXISTS && err != ERROR_ALREADY_EXISTS) {
                    throw std::runtime_error(
                        "Cannot create exclusive temporary file (Win32 error " +
                        std::to_string(err) + ")");
                }
            }

            if (handle == INVALID_HANDLE_VALUE) {
                throw std::runtime_error("Cannot allocate a unique temporary filename");
            }

            // If the process is terminated abruptly, closing this handle
            // causes Windows to delete the staging file.
            set_delete_disposition(handle, true);
        } catch (...) {
            if (handle != INVALID_HANDLE_VALUE) {
                CloseHandle(handle);
                handle = INVALID_HANDLE_VALUE;
                // Best effort: the file was created but is not yet
                // delete-pending, and it would otherwise linger until the next
                // startup cleanup.
                if (!path.empty())
                    DeleteFileW(path.c_str());
            }
            LocalFree(sd);
            throw;
        }

        LocalFree(sd);
    }

    TempFile(const TempFile&) = delete;
    TempFile& operator=(const TempFile&) = delete;

    ~TempFile() {
        if (handle != INVALID_HANDLE_VALUE) {
            if (!committed) {
                FILE_DISPOSITION_INFO info{};
                info.DeleteFile = TRUE;
                SetFileInformationByHandle(
                    handle, FileDispositionInfo, &info, sizeof(info));
            }
            CloseHandle(handle);
            handle = INVALID_HANDLE_VALUE;
        }
    }

    void write(const Byte* data, size_t size) {
        while (size != 0) {
            const DWORD part = static_cast<DWORD>(
                size > 0x7fffffffU ? 0x7fffffffU : size);
            DWORD written = 0;
            if (!WriteFile(handle, data, part, &written, nullptr) ||
                written == 0) {
                throw std::runtime_error(
                    "Temporary file write error (Win32 error " +
                    std::to_string(GetLastError()) + ")");
            }
            data += written;
            size -= written;
        }
    }

    void close_for_commit(const fs::path& output) {
        if (handle == INVALID_HANDLE_VALUE)
            throw std::runtime_error("Temporary file handle is not open");

        if (!FlushFileBuffers(handle)) {
            throw std::runtime_error(
                "Temporary file flush error (Win32 error " +
                std::to_string(GetLastError()) + ")");
        }

        // Use the documented Win32 same-volume rename form: RootDirectory is
        // NULL and FileName is the full absolute destination path. Some Windows
        // builds reject a non-NULL RootDirectory in SetFileInformationByHandle
        // with ERROR_INVALID_PARAMETER even when the relative-name form appears
        // to match the FILE_RENAME_INFO documentation.
        fs::path absolute_output = fs::absolute(output).lexically_normal();
        absolute_output.make_preferred();
        const std::wstring target_name = absolute_output.native();
        if (target_name.empty()) {
            throw std::runtime_error("Invalid output filename");
        }

        // FILE_RENAME_INFO is variable-length. Keep a trailing NUL in storage;
        // FileNameLength counts only the UTF-16 path bytes, not that terminator.
        const size_t name_bytes = target_name.size() * sizeof(WCHAR);
        const size_t buffer_bytes =
            offsetof(FILE_RENAME_INFO, FileName) + name_bytes + sizeof(WCHAR);
        std::vector<Byte> storage(buffer_bytes, 0);
        auto* info = reinterpret_cast<FILE_RENAME_INFO*>(storage.data());
        info->ReplaceIfExists = FALSE;
        info->RootDirectory = nullptr;
        info->FileNameLength = static_cast<DWORD>(name_bytes);
        std::memcpy(info->FileName, target_name.c_str(), name_bytes + sizeof(WCHAR));

        // Do not let the staging-only HIDDEN/TEMPORARY attributes leak into
        // the final user-visible output file. Clear only the bits this program
        // set: FILE_ATTRIBUTE_NORMAL would also drop ARCHIVE (used by backup
        // tools) and inherited attributes such as NOT_CONTENT_INDEXED.
        FILE_BASIC_INFO basic{};
        if (!GetFileInformationByHandleEx(
                handle, FileBasicInfo, &basic, sizeof(basic))) {
            const DWORD err = GetLastError();
            throw std::runtime_error(
                "Cannot read staging-file attributes (Win32 error " +
                std::to_string(err) + ")");
        }
        basic.FileAttributes &= ~static_cast<DWORD>(
            FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_TEMPORARY);
        if (basic.FileAttributes == 0)
            basic.FileAttributes = FILE_ATTRIBUTE_NORMAL;
        if (!SetFileInformationByHandle(
                handle, FileBasicInfo, &basic, sizeof(basic))) {
            const DWORD err = GetLastError();
            throw std::runtime_error(
                "Cannot normalize staging-file attributes (Win32 error " +
                std::to_string(err) + ")");
        }

        // Clear delete-pending only immediately before rename. If the rename
        // fails, restore delete-pending so closing the staging handle deletes it.
        set_delete_disposition(handle, false);

        const BOOL renamed = SetFileInformationByHandle(
            handle, FileRenameInfo, info, static_cast<DWORD>(buffer_bytes));
        const DWORD rename_error = renamed ? ERROR_SUCCESS : GetLastError();

        if (!renamed) {
            FILE_DISPOSITION_INFO del{};
            del.DeleteFile = TRUE;
            SetFileInformationByHandle(
                handle, FileDispositionInfo, &del, sizeof(del));

            std::string message = win32_error(
                "Cannot atomically commit output without overwriting",
                rename_error);
            if (rename_error == ERROR_ALREADY_EXISTS ||
                rename_error == ERROR_FILE_EXISTS) {
                message += "; the output file already exists";
            } else if (rename_error == ERROR_ACCESS_DENIED) {
                message +=
                    "; the output file exists or the destination is not writable";
            }
            throw std::runtime_error(message);
        }

        committed = true;
        CloseHandle(handle);
        handle = INVALID_HANDLE_VALUE;
    }

    void commit(const fs::path& output) {
        close_for_commit(output);
    }
};

// Orphan-cleanup ownership verification.
//
// A matching file name and "not a directory, not a reparse point" are not proof
// that this program created the file: anyone who can write to the destination
// directory can create a file with that name. Deleting by name alone could
// therefore destroy another account's file on a shared volume (or be baited
// into deleting something this program does not own).
//
// Before anything is deleted, the opened file must additionally:
//   * be owned by this process token's owner or user SID,
//   * carry a protected DACL consisting of exactly two ACCESS_ALLOWED ACEs:
//     FILE_ALL_ACCESS for SYSTEM and FILE_ALL_ACCESS for OWNER RIGHTS - the
//     DACL TempFile creates ("D:P(A;;FA;;;SY)(A;;FA;;;OW)"),
//   * have exactly one hard link (a freshly created staging file never has
//     more; a second name means someone else linked to it).
//
// If any check cannot be performed, the file is skipped. If even this process's
// own SIDs cannot be read, the whole cleanup is skipped.
//
// Limits: this proves the file's security metadata is *consistent* with this
// program's staging files. It does not prove authorship. A process running as
// the same Windows user can create an identical file; a process running as an
// administrator can too. Against other unprivileged users it does hold, because
// they cannot set the owner of a file they create and cannot make the DACL
// theirs. See SECURITY-FIXES.md.

struct CleanupSecurityContext {
    std::vector<Byte> token_owner;
    std::vector<Byte> token_user;
    std::vector<Byte> system_sid;
    std::vector<Byte> owner_rights_sid;
    bool ready = false;

    PSID owner() { return reinterpret_cast<PSID>(token_owner.data()); }
    PSID user() { return reinterpret_cast<PSID>(token_user.data()); }
    PSID system() { return reinterpret_cast<PSID>(system_sid.data()); }
    PSID owner_rights() { return reinterpret_cast<PSID>(owner_rights_sid.data()); }
};

// Copies a SID owned by the token information buffer into `out`.
static bool token_sid(TOKEN_INFORMATION_CLASS kind, std::vector<Byte>& out) {
    HANDLE token = INVALID_HANDLE_VALUE;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return false;

    bool ok = false;
    DWORD needed = 0;
    if (!GetTokenInformation(token, kind, nullptr, 0, &needed) &&
        GetLastError() == ERROR_INSUFFICIENT_BUFFER && needed != 0) {
        std::vector<Byte> buffer(needed);
        if (GetTokenInformation(token, kind, buffer.data(), needed, &needed)) {
            PSID sid = (kind == TokenOwner)
                ? reinterpret_cast<TOKEN_OWNER*>(buffer.data())->Owner
                : reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid;
            if (sid && IsValidSid(sid)) {
                const DWORD length = GetLengthSid(sid);
                out.assign(
                    reinterpret_cast<const Byte*>(sid),
                    reinterpret_cast<const Byte*>(sid) + length);
                ok = true;
            }
        }
    }
    CloseHandle(token);
    return ok;
}

static bool string_sid(const wchar_t* text, std::vector<Byte>& out) {
    PSID sid = nullptr;
    if (!ConvertStringSidToSidW(text, &sid))
        return false;

    bool ok = false;
    if (IsValidSid(sid)) {
        const DWORD length = GetLengthSid(sid);
        out.assign(
            reinterpret_cast<const Byte*>(sid),
            reinterpret_cast<const Byte*>(sid) + length);
        ok = true;
    }
    LocalFree(sid);
    return ok;
}

static CleanupSecurityContext make_cleanup_security_context() {
    CleanupSecurityContext context;
    const bool ok =
        token_sid(TokenOwner, context.token_owner) &&
        token_sid(TokenUser, context.token_user) &&
        string_sid(L"S-1-5-18", context.system_sid) &&
        string_sid(L"S-1-3-4", context.owner_rights_sid);
    context.ready = ok;
    return context;
}

static bool sid_matches_process(PSID sid, CleanupSecurityContext& context) {
    if (!sid || !IsValidSid(sid))
        return false;
    // New files are created with the token's default owner, which for an
    // elevated administrator token is the Administrators group rather than the
    // user SID. Accept either, so staging files written at both elevation
    // levels are recognised - and only those.
    return EqualSid(sid, context.owner()) || EqualSid(sid, context.user());
}

// The staging-file DACL is protected ("D:P") and contains exactly one
// FILE_ALL_ACCESS ACE for SYSTEM and one for OWNER RIGHTS, both non-inherited.
// Anything else (extra ACEs, inheritance, a permissive "Everyone" entry) means
// the file is not the shape this program creates.
static bool dacl_matches_staging(
    CleanupSecurityContext& context,
    PSECURITY_DESCRIPTOR descriptor,
    PACL dacl
) {
    if (!descriptor || !dacl || !IsValidAcl(dacl))
        return false;

    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (!GetSecurityDescriptorControl(descriptor, &control, &revision))
        return false;
    if (!(control & SE_DACL_PRESENT) || !(control & SE_DACL_PROTECTED))
        return false;

    ACL_SIZE_INFORMATION info{};
    if (!GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation))
        return false;
    if (info.AceCount != 2)
        return false;

    bool saw_system = false;
    bool saw_owner_rights = false;

    for (DWORD index = 0; index < info.AceCount; ++index) {
        void* raw = nullptr;
        if (!GetAce(dacl, index, &raw))
            return false;

        const auto* header = static_cast<const ACE_HEADER*>(raw);
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE || header->AceFlags != 0)
            return false;

        auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        if (ace->Mask != FILE_ALL_ACCESS)
            return false;

        PSID ace_sid = reinterpret_cast<PSID>(&ace->SidStart);
        if (!saw_system && EqualSid(ace_sid, context.system())) {
            saw_system = true;
        } else if (!saw_owner_rights && EqualSid(ace_sid, context.owner_rights())) {
            saw_owner_rights = true;
        } else {
            return false; // duplicate or unexpected trustee
        }
    }

    return saw_system && saw_owner_rights;
}

static bool staging_file_security_matches(
    HANDLE handle,
    CleanupSecurityContext& context
) {
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;

    const DWORD status = GetSecurityInfo(
        handle,
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &dacl, nullptr, &descriptor);
    if (status != ERROR_SUCCESS)
        return false;

    bool matches = false;
    if (sid_matches_process(owner, context) &&
        dacl_matches_staging(context, descriptor, dacl)) {
        FILE_STANDARD_INFO standard{};
        if (GetFileInformationByHandleEx(
                handle, FileStandardInfo, &standard, sizeof(standard))) {
            matches = standard.NumberOfLinks == 1;
        }
    }

    LocalFree(descriptor);
    return matches;
}

// Remove abandoned staging files in the destination directory.
// An active staging file is opened with share-mode 0, so this routine cannot
// acquire it and will safely skip it. Deletion happens on the verified handle,
// so a path swap between the checks and the delete cannot redirect it to a
// different object.
static void cleanup_orphan_temp_files(const fs::path& output) {
    const fs::path parent = output_directory(output);

    std::error_code ec;
    if (!fs::is_directory(parent, ec) || ec)
        return;

    CleanupSecurityContext security = make_cleanup_security_context();
    if (!security.ready)
        return; // cannot verify ownership at all: delete nothing

    const size_t prefix_len = std::wcslen(TempFile::PREFIX);

    for (fs::directory_iterator it(parent, ec), last; !ec && it != last;
         it.increment(ec)) {
        const fs::path candidate = it->path();
        const std::wstring filename = candidate.filename().native();

        // 1. Name must match the staging pattern exactly.
        if (filename.size() != prefix_len + 32 + 4 ||
            filename.compare(0, prefix_len, TempFile::PREFIX) != 0 ||
            filename.compare(filename.size() - 4, 4, L".tmp") != 0) {
            continue;
        }
        bool valid_random_name = true;
        for (size_t i = prefix_len; i < prefix_len + 32; ++i) {
            const wchar_t c = filename[i];
            if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) {
                valid_random_name = false;
                break;
            }
        }
        if (!valid_random_name)
            continue;

        // 2. Open exclusively. An active staging file holds the name with share
        //    mode 0, so it cannot be acquired here and is left alone.
        HANDLE h = CreateFileW(
            candidate.c_str(),
            DELETE | READ_CONTROL | FILE_READ_ATTRIBUTES,
            0,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (h == INVALID_HANDLE_VALUE)
            continue; // active, inaccessible, or gone

        bool removable = false;
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if (GetFileInformationByHandleEx(
                h, FileAttributeTagInfo, &tag, sizeof(tag)) &&
            !(tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
            !(tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            // 3. Owner, DACL and hard-link checks.
            removable = staging_file_security_matches(h, security);
        }

        if (removable) {
            FILE_DISPOSITION_INFO del{};
            del.DeleteFile = TRUE;
            SetFileInformationByHandle(h, FileDispositionInfo, &del, sizeof(del));
        }
        CloseHandle(h);
    }
}

static void check_sodium(int result, const char* message) {
    if (result != 0)
        throw std::runtime_error(message);
}

static void derive_key(
    SecurePassword& password,
    const Byte* salt,
    SodiumKey& key
) {
    constexpr unsigned long long OPSLIMIT = 3;
    constexpr size_t MEMLIMIT = 256ULL * 1024 * 1024;

    const int result = crypto_pwhash(
        key.data(),
        key.size(),
        reinterpret_cast<const char*>(password.data()),
        static_cast<unsigned long long>(password.size()),
        salt,
        OPSLIMIT,
        MEMLIMIT,
        crypto_pwhash_ALG_ARGON2ID13
    );

    // crypto_pwhash() has consumed the password. Wipe and release it now,
    // before any file encryption/decryption work begins.
    password.clear();

    check_sodium(result, "Argon2id key derivation failed");
}

static void make_aad(
    Aad& aad,
    const FileHeader& header,
    const Byte length_bytes[4]
) {
    std::memcpy(aad.data(), header.data(), header.size());
    std::memcpy(
        aad.data() + header.size(),
        length_bytes,
        4
    );
}

static void encode_u32_le(uint32_t value, Byte out[4]) {
    out[0] = static_cast<Byte>(value);
    out[1] = static_cast<Byte>(value >> 8);
    out[2] = static_cast<Byte>(value >> 16);
    out[3] = static_cast<Byte>(value >> 24);
}

static uint32_t decode_u32_le(const Byte in[4]) {
    return
        static_cast<uint32_t>(in[0]) |
        (static_cast<uint32_t>(in[1]) << 8) |
        (static_cast<uint32_t>(in[2]) << 16) |
        (static_cast<uint32_t>(in[3]) << 24);
}

static void encrypt_file(
    InputFile& in,
    const fs::path& output_path,
    TempFile& temp,
    SecurePassword& password
) {
    FileHeader header{};
    std::memcpy(header.data(), "XCH2", 4);

    Byte* salt = header.data() + 4;
    Byte* stream_header = salt + SALT_SIZE;

    randombytes_buf(salt, SALT_SIZE);

    SodiumKey key;
    derive_key(password, salt, key);

    SecureStreamState state;

    check_sodium(
        crypto_secretstream_xchacha20poly1305_init_push(
            state.get(),
            stream_header,
            key.data()
        ),
        "Secretstream initialization failed"
    );

    // The stream state holds its own copy of the key.
    key.release();

    temp.write(header.data(), header.size());

    PlainBuffer current(BLOCK_SIZE);
    PlainBuffer next(BLOCK_SIZE);
    std::vector<Byte> cipher(MAX_CIPHER_SIZE);

    size_t current_size = in.read_some(current.data(), current.size());

    while (true) {
        size_t next_size = 0;

        if (current_size != 0)
            next_size = in.read_some(next.data(), next.size());

        const bool is_final = (next_size == 0);

        // read_some() returns less than a full block only after a zero-byte
        // read, so a non-final short block means the input grew after that EOF
        // was observed. Never emit a MESSAGE record smaller than BLOCK_SIZE.
        if (!is_final && current_size != BLOCK_SIZE) {
            throw std::runtime_error(
                "Input file grew while it was being encrypted");
        }

        const unsigned char tag = is_final
            ? crypto_secretstream_xchacha20poly1305_TAG_FINAL
            : crypto_secretstream_xchacha20poly1305_TAG_MESSAGE;

        // Ciphertext size is plaintext size + 17 bytes.
        const uint32_t expected_cipher_size =
            static_cast<uint32_t>(current_size + TAG_SIZE);

        Byte length_bytes[4];
        encode_u32_le(expected_cipher_size, length_bytes);

        Aad aad;
        make_aad(aad, header, length_bytes);

        unsigned long long cipher_size = 0;

        check_sodium(
            crypto_secretstream_xchacha20poly1305_push(
                state.get(),
                cipher.data(),
                &cipher_size,
                current.data(),
                static_cast<unsigned long long>(current_size),
                aad.data(),
                aad.size(),
                tag
            ),
            "Secretstream encryption failed"
        );

        if (cipher_size != expected_cipher_size)
            throw std::runtime_error("Unexpected ciphertext size");

        temp.write(length_bytes, sizeof(length_bytes));
        temp.write(cipher.data(), static_cast<size_t>(cipher_size));

        if (is_final)
            break;

        current.swap(next);
        current_size = next_size;
    }

    temp.commit(output_path);
}

static void decrypt_file(
    InputFile& in,
    const FileHeader& header,
    const fs::path& output_path,
    TempFile& temp,
    SecurePassword& password
) {
    const Byte* salt = header.data() + 4;
    const Byte* stream_header = salt + SALT_SIZE;

    SodiumKey key;
    derive_key(password, salt, key);

    SecureStreamState state;

    check_sodium(
        crypto_secretstream_xchacha20poly1305_init_pull(
            state.get(),
            stream_header,
            key.data()
        ),
        "Secretstream initialization failed"
    );

    key.release();

    std::vector<Byte> cipher(MAX_CIPHER_SIZE);
    PlainBuffer plain(BLOCK_SIZE);

    bool saw_final = false;

    while (true) {
        Byte length_bytes[4];

        // End of file is decided solely by read_some() returning zero bytes;
        // a partial length is a truncated file, not EOF.
        const size_t length_read =
            in.read_some(length_bytes, sizeof(length_bytes));
        if (length_read == 0)
            throw std::runtime_error("Missing FINAL record");
        if (length_read != sizeof(length_bytes)) {
            throw std::runtime_error(
                "Unexpected end of file while reading the record length "
                "(expected 4 bytes, got " + std::to_string(length_read) + ")");
        }

        const uint32_t cipher_size = decode_u32_le(length_bytes);

        if (cipher_size < TAG_SIZE ||
            static_cast<size_t>(cipher_size) > MAX_CIPHER_SIZE) {
            throw std::runtime_error("Invalid record length");
        }

        in.read_exact(cipher.data(), cipher_size, "the encrypted record");

        Aad aad;
        make_aad(aad, header, length_bytes);

        unsigned long long plain_size = 0;
        unsigned char tag = 0;

        check_sodium(
            crypto_secretstream_xchacha20poly1305_pull(
                state.get(),
                plain.data(),
                &plain_size,
                &tag,
                cipher.data(),
                cipher_size,
                aad.data(),
                aad.size()
            ),
            "Authentication failed: wrong password or damaged file"
        );

        if (tag == crypto_secretstream_xchacha20poly1305_TAG_MESSAGE) {
            if (plain_size != BLOCK_SIZE)
                throw std::runtime_error("Invalid MESSAGE block size");
        } else if (
            tag == crypto_secretstream_xchacha20poly1305_TAG_FINAL
        ) {
            // An empty FINAL after MESSAGE records is accepted. This encryptor
            // never emits it (an empty file is a single empty FINAL), but an
            // older writer could, and accepting it is harmless: forging one
            // requires the key.
            if (plain_size > BLOCK_SIZE)
                throw std::runtime_error("Invalid FINAL block size");

            saw_final = true;
        } else {
            throw std::runtime_error("Unexpected Secretstream tag");
        }

        if (plain_size != 0)
            temp.write(plain.data(), static_cast<size_t>(plain_size));

        if (saw_final) {
            // FINAL must be the last record: the next read must hit EOF.
            Byte trailing = 0;
            if (in.read_some(&trailing, 1) != 0)
                throw std::runtime_error("Unexpected data after FINAL record");
            break;
        }
    }

    temp.commit(output_path);
}

class ConsoleInputMode {
    HANDLE handle_ = INVALID_HANDLE_VALUE;
    DWORD old_mode_ = 0;
    bool changed_ = false;

public:
    explicit ConsoleInputMode(HANDLE handle) : handle_(handle) {
        if (!GetConsoleMode(handle_, &old_mode_))
            throw std::runtime_error(
                win32_error("Password input requires an interactive console",
                            GetLastError()));

        // Character-at-a-time mode: no line editing and no echo. Cooked line
        // input caps the password at the console buffer size (silently
        // truncating it) and may record the line in the console's command
        // history. ENABLE_PROCESSED_INPUT stays enabled, so Ctrl+C still
        // raises CTRL_C_EVENT instead of becoming password input.
        const DWORD new_mode =
            old_mode_ & ~(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT);
        if (!SetConsoleMode(handle_, new_mode)) {
            throw std::runtime_error(
                win32_error("Cannot switch the console to password mode",
                            GetLastError()));
        }
        changed_ = true;

        g_saved_console.store(handle_);
        g_saved_mode.store(old_mode_);
        g_saved_mode_valid.store(true);

        if (!g_control_handler_installed.exchange(true)) {
            if (!SetConsoleCtrlHandler(console_control_handler, TRUE)) {
                g_control_handler_installed.store(false);
                // Not fatal: restoring echo on Ctrl+C is best effort.
            }
        }
    }

    ConsoleInputMode(const ConsoleInputMode&) = delete;
    ConsoleInputMode& operator=(const ConsoleInputMode&) = delete;

    ~ConsoleInputMode() {
        g_saved_mode_valid.store(false);
        if (changed_)
            SetConsoleMode(handle_, old_mode_);
    }

private:
    static std::atomic<HANDLE> g_saved_console;
    static std::atomic<DWORD> g_saved_mode;
    static std::atomic<bool> g_saved_mode_valid;
    static std::atomic<bool> g_control_handler_installed;

    static BOOL WINAPI console_control_handler(DWORD type) {
        const bool terminating =
            type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT ||
            type == CTRL_CLOSE_EVENT || type == CTRL_LOGOFF_EVENT ||
            type == CTRL_SHUTDOWN_EVENT;
        if (terminating && g_saved_mode_valid.exchange(false)) {
            const HANDLE console = g_saved_console.load();
            if (console != INVALID_HANDLE_VALUE)
                SetConsoleMode(console, g_saved_mode.load());
        }
        // FALSE = let the default handler terminate the process.
        return FALSE;
    }
};

std::atomic<HANDLE> ConsoleInputMode::g_saved_console{INVALID_HANDLE_VALUE};
std::atomic<DWORD> ConsoleInputMode::g_saved_mode{0};
std::atomic<bool> ConsoleInputMode::g_saved_mode_valid{false};
std::atomic<bool> ConsoleInputMode::g_control_handler_installed{false};

class ConsoleHandle {
    HANDLE handle_ = INVALID_HANDLE_VALUE;

public:
    ConsoleHandle() {
        handle_ = CreateFileW(
            L"CONIN$",
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            0,
            nullptr);
        if (handle_ == INVALID_HANDLE_VALUE)
            throw std::runtime_error(
                win32_error("Cannot open Windows console input",
                            GetLastError()));
    }

    ConsoleHandle(const ConsoleHandle&) = delete;
    ConsoleHandle& operator=(const ConsoleHandle&) = delete;

    ~ConsoleHandle() {
        if (handle_ != INVALID_HANDLE_VALUE)
            CloseHandle(handle_);
    }

    HANDLE get() const noexcept { return handle_; }
};

// Prompts and masking are written to the console screen buffer, not to stdout,
// so redirecting output does not pollute files with the password prompt.
// When no console output exists, the prompt falls back to stderr.
class ConsoleOutput {
    HANDLE handle_ = INVALID_HANDLE_VALUE;

public:
    ConsoleOutput() {
        handle_ = CreateFileW(
            L"CONOUT$",
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            0,
            nullptr);
    }

    ConsoleOutput(const ConsoleOutput&) = delete;
    ConsoleOutput& operator=(const ConsoleOutput&) = delete;

    ~ConsoleOutput() {
        if (handle_ != INVALID_HANDLE_VALUE)
            CloseHandle(handle_);
    }

    void puts(const wchar_t* text) {
        const size_t length = std::wcslen(text);
        if (length == 0)
            return;

        size_t done = 0;
        if (handle_ != INVALID_HANDLE_VALUE) {
            while (done < length) {
                const DWORD part = static_cast<DWORD>(
                    (std::min)(length - done, static_cast<size_t>(4096)));
                DWORD written = 0;
                if (!WriteConsoleW(handle_, text + done, part, &written,
                                   nullptr) ||
                    written == 0) {
                    break;
                }
                done += written;
            }
        }
        if (done == length)
            return;
        if (done != 0)
            return; // partially written to the console; do not duplicate it

        for (size_t i = 0; i < length; ++i) {
            std::cerr.put(text[i] < 0x80 ? static_cast<char>(text[i]) : '?');
        }
        std::cerr.flush();
    }
};

static bool is_high_surrogate(wchar_t value) noexcept {
    return value >= 0xD800 && value <= 0xDBFF;
}

static bool is_low_surrogate(wchar_t value) noexcept {
    return value >= 0xDC00 && value <= 0xDFFF;
}

// Erases one visible character from the password line. A UTF-16 surrogate pair
// is removed as a unit, so a half pair cannot be left behind (that would make
// the buffer invalid UTF-16 and fail the strict conversion later). One mask
// character was printed per code unit, so the same number of two-cell erasures
// is emitted.
static void erase_last_character(
    wchar_t* buffer,
    size_t& length,
    ConsoleOutput& out
) {
    if (length == 0)
        return;

    size_t removed = 1;
    if (length >= 2 &&
        is_low_surrogate(buffer[length - 1]) &&
        is_high_surrogate(buffer[length - 2])) {
        removed = 2;
    }

    length -= removed;
    for (size_t i = 0; i < removed; ++i)
        out.puts(L"\b \b");
}

// Reads the password one character at a time so the length limit is enforced
// exactly, over-long input is rejected instead of silently truncated, and the
// console never performs line editing or history recording.
static SecurePassword get_password(const wchar_t* prompt) {
    constexpr size_t WIDE_CAPACITY = MAX_PASSWORD_UNITS + 2;

    SecureMemory wide(WIDE_CAPACITY * sizeof(wchar_t));
    auto* wide_chars = reinterpret_cast<wchar_t*>(wide.data());

    ConsoleHandle console;
    ConsoleInputMode mode(console.get());
    ConsoleOutput out;

    out.puts(prompt);

    size_t length = 0;
    bool overflow = false;
    bool finished = false;

    while (!finished) {
        wchar_t ch = 0;
        DWORD received = 0;

        if (!ReadConsoleW(console.get(), &ch, 1, &received, nullptr)) {
            const DWORD err = GetLastError();
            out.puts(L"\r\n");
            if (err == ERROR_OPERATION_ABORTED)
                throw std::runtime_error("Password entry was cancelled");
            throw std::runtime_error(
                win32_error("Cannot read password from console", err));
        }
        if (received == 0)
            continue;

        if (ch == L'\r' || ch == L'\n') {
            finished = true;
        } else if (ch == L'\b' || ch == 0x7f) {
            erase_last_character(wide_chars, length, out);
        } else if (ch == 0x15) { // Ctrl+U: erase the whole line
            while (length != 0)
                erase_last_character(wide_chars, length, out);
        } else if (overflow) {
            // Keep draining so the tail of an over-long line cannot leak into
            // a later prompt; the run is rejected below.
            continue;
        } else if (length == MAX_PASSWORD_UNITS) {
            overflow = true;
        } else {
            wide_chars[length++] = ch;
            // One mask character per UTF-16 code unit; Backspace removes a
            // surrogate pair as a unit and erases both cells.
            out.puts(L"*");
        }
    }

    out.puts(L"\r\n");

    // Discard anything typed ahead (for example the LF of a pasted CRLF).
    // Failure is not fatal: the password has already been read.
    FlushConsoleInputBuffer(console.get());

    if (overflow) {
        throw std::runtime_error(
            "Password is too long (maximum 4094 UTF-16 code units)");
    }
    if (length == 0)
        throw std::runtime_error("Password cannot be empty");

    const int needed = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        wide_chars,
        static_cast<int>(length),
        nullptr,
        0,
        nullptr,
        nullptr);

    if (needed <= 0)
        throw std::runtime_error("Password contains invalid UTF-16");

    SecureMemory utf8(static_cast<size_t>(needed) + 1);
    const int converted = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        wide_chars,
        static_cast<int>(length),
        reinterpret_cast<char*>(utf8.data()),
        needed,
        nullptr,
        nullptr);

    if (converted != needed)
        throw std::runtime_error("Password UTF-8 conversion failed");

    // Wipes the UTF-16 copy and releases the locked allocation immediately;
    // only the UTF-8 form survives.
    wide.release();

    return SecurePassword(std::move(utf8), static_cast<size_t>(needed));
}

static std::vector<std::wstring> get_arguments() {
    int count = 0;
    LPWSTR* raw = CommandLineToArgvW(GetCommandLineW(), &count);
    if (!raw) {
        throw std::runtime_error(
            win32_error("Cannot parse the command line", GetLastError()));
    }
    std::vector<std::wstring> args;
    try {
        args.reserve(static_cast<size_t>(count));
        for (int i = 0; i < count; ++i)
            args.emplace_back(raw[i]);
    } catch (...) {
        LocalFree(raw);
        throw;
    }
    LocalFree(raw);
    return args;
}

int main() {
    try {
        // A1: take the arguments as UTF-16 from the command line. The C runtime
        // argv[] is encoded in the ANSI code page, so non-ASCII names were
        // mis-decoded by fs::u8path().
        const std::vector<std::wstring> args = get_arguments();
        if (args.size() != 4) {
            std::cerr
                << "Usage:\n"
                << "  xchacha.exe input output /e\n"
                << "  xchacha.exe input output /d\n";
            return 1;
        }

        const std::wstring& mode = args[3];
        if (mode != L"/e" && mode != L"/d")
            throw std::runtime_error("Mode must be /e or /d");

        if (sodium_init() < 0)
            throw std::runtime_error("libsodium initialization failed");

        const fs::path input_path(args[1]);
        const fs::path output_path(args[2]);

        if (output_path.filename().empty())
            throw std::runtime_error("Output path must name a file");

        // A6: validate everything cheap before touching the file system,
        // deleting orphans or asking for a password.
        //
        // Some standard libraries report "no such file" through the error_code
        // even though "not found" is the expected answer here, so that one
        // condition is cleared explicitly instead of aborting the run.
        std::error_code ec;

        const fs::file_status input_status = fs::status(input_path, ec);
        if (ec == std::errc::no_such_file_or_directory)
            ec.clear();
        if (ec)
            throw std::runtime_error(
                "Cannot inspect the input path: " + ec.message());
        if (!fs::exists(input_status))
            throw std::runtime_error("Input file does not exist");
        if (!fs::is_regular_file(input_status))
            throw std::runtime_error("Input is not a regular file");

        // C5: symlink_status() also rejects a dangling symbolic link at the
        // destination, which fs::exists() would have passed.
        const fs::file_status output_status =
            fs::symlink_status(output_path, ec);
        if (ec == std::errc::no_such_file_or_directory)
            ec.clear();
        if (ec)
            throw std::runtime_error(
                "Cannot inspect the output path: " + ec.message());
        if (fs::exists(output_status))
            throw std::runtime_error("Output file already exists");

        const fs::path out_dir = output_directory(output_path);
        ec.clear();
        const bool out_dir_exists = fs::is_directory(out_dir, ec);
        if (ec == std::errc::no_such_file_or_directory)
            ec.clear();
        if (ec)
            throw std::runtime_error(
                "Cannot inspect the output directory: " + ec.message());
        if (!out_dir_exists)
            throw std::runtime_error("Output directory does not exist");

        // Only now clean abandoned staging files.
        cleanup_orphan_temp_files(output_path);

        // C4: read-only share mode, so the input cannot change under us.
        InputFile input(input_path);

        FileHeader header{};
        if (mode == L"/d") {
            input.read_exact(
                header.data(), header.size(), "the XCH2 file header");
            if (std::memcmp(header.data(), "XCH2", 4) != 0)
                throw std::runtime_error("Invalid XCH2 file header");
        }

        // Create the staging file before the prompt: an unwritable destination
        // now fails immediately instead of after the password has been typed.
        TempFile temp(output_path);

        SecurePassword password = get_password(L"Password: ");

        if (mode == L"/e") {
            // A2: a typo on a single prompt would produce a file nobody can
            // decrypt. The second copy is compared and released immediately.
            SecurePassword confirmation =
                get_password(L"Confirm password: ");
            if (!passwords_equal(password, confirmation))
                throw std::runtime_error("Passwords do not match");
            confirmation.clear();
        }

        if (mode == L"/e") {
            encrypt_file(input, output_path, temp, password);
            std::cout << "Encryption successful.\n";
        } else {
            decrypt_file(input, header, output_path, temp, password);
            std::cout << "Decryption successful.\n";
        }

        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << '\n';
        return 1;
    }
}

/*
g++ xchacha_v5.cpp -o xchacha.exe -std=c++17 -O2 -s^
    -ID:\libsodium\include ^
    -LD:\libsodium\lib ^
    -static -Wl,-Bstatic -lsodium -Wl,-Bdynamic ^
    -lws2_32 -liphlpapi -ladvapi32 -lshell32
*/
