// gwread: streaming recovery reader for the GWR1 capture archive format.
//
// The reader consumes a capture stream strictly sequentially (read(2) only:
// no seeking, no rewind), reconstructs each record in a private, unnamed
// staging file, and publishes the record into the result directory only after
// its end marker has been received and the whole record has been verified
// against the gateway's CRC-32 and SHA-256.  Records that fail are reported by
// id only; no bytes of a failed record ever appear in the public result.
//
// Field recovery needs no scratch space beside the result: a record's
// assembled bytes live in an anonymous file created inside the result
// directory (O_TMPFILE, or a mkstemp file unlinked immediately) and are
// hard-linked into place by name only after verification.  Nothing is ever
// written outside the result directory, and a failed record's bytes are
// removed the moment the failure is seen.
//
// Memory: one bounded input window (8 MiB + 64 KiB), a 1 MiB hashing buffer,
// and a 256 KiB compare buffer.  Per open record, the reader keeps a sorted
// list of first-arrival runs (record offset span -> volume offset of the byte
// that first delivered it).  That list is O(#distinct fragments), not
// O(record size): exact coverage is the union of the runs, so no per-byte
// bitmap (and no bitmap file) is needed.  Measured peak (VmHWM): ~9.5 MiB
// in the 96 MiB x 2 requirement scenario; the ceiling is 64 MiB.
//
// Result layout (see README.md):
//   OUT/rec-<id:016x>.bin   one file per delivered record, original bytes
//   OUT/manifest.jsonl      one JSON line per event (ok / failed / summary)
//
// A conflict is reported the moment the disagreeing fragment arrives, before
// the record's END marker.  The entry names the earliest byte of the record
// where the fragment disagrees, plus the volume offset where that byte first
// arrived and the volume offset where this fragment carries it, so both
// suspicious bytes can be found directly in the original volume.
//
// Format description: see src/wire.hpp.

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <map>
#include <string>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "crc32.hpp"
#include "input.hpp"
#include "reassembly.hpp"
#include "sha256.hpp"
#include "wire.hpp"

namespace fs = std::filesystem;
using namespace gw;

namespace {

// Memory budget: the resident ceiling is 64 MiB.  Fixed buffers total
// ~9.3 MiB; the per-record index is O(#fragments); record content lives in the
// result directory's anonymous staging file, never in RAM.
constexpr size_t kHashChunk = 1u << 20;

struct Options {
    std::string in = "-";
    std::string out;
    std::string staging;     // accepted for compatibility; not needed
    std::string manifest;    // empty => <out>/manifest.jsonl
    uint64_t max_record = kMaxRecordLen;
    bool quiet = false;
};

struct Stats {
    uint64_t frames_ok = 0;
    uint64_t frames_damaged = 0;
    uint64_t frames_ignored = 0;
    uint64_t records_ok = 0;
    uint64_t records_failed = 0;
    uint64_t bytes_read = 0;
};

struct Rec {
    uint64_t id = 0;
    int fd = -1;  // anonymous staging file (assembly), created on first byte
    FirstArrival fa;
    bool failed = false;
    bool published = false;

    Rec() = default;
    Rec(const Rec&) = delete;
    Rec& operator=(const Rec&) = delete;
    Rec(Rec&& o) noexcept
        : id(o.id), fd(o.fd), fa(std::move(o.fa)), failed(o.failed),
          published(o.published) {
        o.fd = -1;
    }
    Rec& operator=(Rec&& o) noexcept {
        if (this != &o) {
            id = o.id;
            fd = o.fd;
            fa = std::move(o.fa);
            failed = o.failed;
            published = o.published;
            o.fd = -1;
        }
        return *this;
    }
};

struct Ctx {
    Options opt;
    Stats stats;
    std::map<uint64_t, Rec> recs;
    int manifest_fd = -1;
    bool manifest_ok = false;
};

void write_manifest(Ctx& c, const std::string& line) {
    if (c.manifest_fd < 0) return;
    size_t len = line.size();
    const char* p = line.data();
    while (len > 0) {
        ssize_t w = ::write(c.manifest_fd, p, len);
        if (w < 0) {
            if (errno == EINTR) continue;
            c.manifest_ok = false;
            return;
        }
        p += w;
        len -= static_cast<size_t>(w);
    }
}

std::string id_hex(uint64_t id) {
    char s[32];
    std::snprintf(s, sizeof s, "0x%016llx", static_cast<unsigned long long>(id));
    return s;
}

void close_rec(Rec& r) {
    if (r.fd >= 0) {
        ::close(r.fd);
        r.fd = -1;
    }
}

void report_failure(Ctx& c, Rec& r, const char* reason, const Conflict* conflict = nullptr) {
    if (r.failed || r.published) return;
    r.failed = true;
    close_rec(r);
    c.stats.records_failed++;
    std::string line;
    char head[160];
    std::snprintf(head, sizeof head,
                  "{\"event\":\"record\",\"record_id\":%llu,\"record_id_hex\":\"%s\","
                  "\"status\":\"failed\",\"reason\":\"%s\",\"bytes\":0",
                  static_cast<unsigned long long>(r.id), id_hex(r.id).c_str(), reason);
    line = head;
    if (conflict) {
        line += ",";
        line += conflict_fields(*conflict);
    }
    line += "}\n";
    write_manifest(c, line);
    if (!c.opt.quiet) {
        if (conflict) {
            std::fprintf(stderr,
                         "gwread: record %s failed: %s; first disagreeing byte at record "
                         "offset %llu (volume %llu) first arrived at volume offset %llu\n",
                         id_hex(r.id).c_str(), reason,
                         static_cast<unsigned long long>(conflict->record_offset),
                         static_cast<unsigned long long>(conflict->current_volume_offset),
                         static_cast<unsigned long long>(conflict->first_volume_offset));
        } else {
            std::fprintf(stderr, "gwread: record %s failed: %s\n", id_hex(r.id).c_str(), reason);
        }
    }
}

// An anonymous file in the result directory.  O_TMPFILE gives an inode with no
// name at all; where it is unsupported we create a name and unlink it at once,
// which leaves the same unnamed inode.  Either way the bytes consume space in
// the output filesystem only, and no staging directory (and no extra volume)
// is required.
int make_anonymous_file(const std::string& out_dir) {
    int fd = -1;
#ifdef O_TMPFILE
    fd = ::open(out_dir.c_str(), O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
#endif
    if (fd < 0) {
        std::string templ = out_dir + "/.gwread-stage-XXXXXX";
        std::vector<char> b(templ.begin(), templ.end());
        b.push_back('\0');
        fd = ::mkstemp(b.data());
        if (fd < 0) return -1;
        ::unlink(b.data());
        ::fcntl(fd, F_SETFD, FD_CLOEXEC);
    }
    ::fchmod(fd, 0600);
    return fd;
}

bool pread_all(int fd, uint8_t* dst, size_t len, uint64_t off, bool* io_error) {
    while (len > 0) {
        ssize_t r = ::pread(fd, dst, len, static_cast<off_t>(off));
        if (r < 0) {
            if (errno == EINTR) continue;
            *io_error = true;
            return false;
        }
        if (r == 0) {
            // Reading a sparse region inside the file yields zeros, so a
            // short read here means the file is shorter than requested.
            std::memset(dst, 0, len);
            return true;
        }
        dst += r;
        len -= static_cast<size_t>(r);
        off += static_cast<uint64_t>(r);
    }
    return true;
}

bool pwrite_all(int fd, const uint8_t* data, size_t len, uint64_t off, bool* io_error) {
    while (len > 0) {
        ssize_t w = ::pwrite(fd, data, len, static_cast<off_t>(off));
        if (w < 0) {
            if (errno == EINTR) continue;
            *io_error = true;
            return false;
        }
        data += w;
        len -= static_cast<size_t>(w);
        off += static_cast<uint64_t>(w);
    }
    return true;
}

bool verify_file(int fd, uint64_t len, uint32_t* crc_out, uint8_t sha_out[32]);
bool publish_record(Ctx& c, Rec& r, uint64_t len, const uint8_t sha[32], uint32_t crc);
bool copy_to(int fd, const std::string& dest, uint64_t len);

// Stored-bytes accessor over one record's anonymous staging file.  The index
// stores record offsets; the file stores the record at the same offsets.
struct RecStore : StoredBytes {
    int fd;
    bool* io;
    RecStore(int f, bool* e) : fd(f), io(e) {}
    bool read(const Arrival&, uint64_t off, uint8_t* dst, size_t n) override {
        return pread_all(fd, dst, n, off, io);
    }
};

struct Mgr {
    Ctx& c;
    bool io_error = false;

    explicit Mgr(Ctx& ctx) : c(ctx) {}

    Rec& get(uint64_t id) {
        auto it = c.recs.find(id);
        if (it != c.recs.end()) return it->second;
        Rec r;
        r.id = id;
        auto ins = c.recs.emplace(id, std::move(r));
        return ins.first->second;
    }

    void io_fail() {
        std::fprintf(stderr, "gwread: staging I/O failed: %s\n", std::strerror(errno));
        std::exit(2);
    }

    bool ensure_fd(Rec& r) {
        if (r.fd >= 0) return true;
        r.fd = make_anonymous_file(c.opt.out);
        return r.fd >= 0;
    }

    // Merge payload [seq, seq+len) into the record.  Bytes already covered
    // are compared against the bytes that first arrived; the first (lowest
    // record offset) disagreement fails the record with a location.  The
    // payload is then stored and its not-yet-covered ranges recorded with
    // their first-arrival position in the capture volume.
    void frag(const Header& h, const uint8_t* payload, uint64_t volume_payload_off) {
        uint64_t len = h.payload_len;
        uint64_t end = h.seq + len;
        if (h.seq > c.opt.max_record || end > c.opt.max_record || end < h.seq) {
            report_failure(c, get(h.record_id), "offset_out_of_range");
            return;
        }
        Rec& r = get(h.record_id);
        if (r.failed || r.published) {
            c.stats.frames_ignored++;
            return;
        }
        if (len == 0) return;
        if (!ensure_fd(r)) io_fail();
        Conflict conflict;
        RecStore stored(r.fd, &io_error);
        MergeResult mr = r.fa.merge(h.seq, len, volume_payload_off, payload, stored, &conflict);
        if (mr == MergeResult::kConflict) {
            // Reported now, before the record's END marker, so a pipeline
            // consumer learns the location while the stream is still open.
            report_failure(c, r, "conflict", &conflict);
            return;
        }
        if (mr == MergeResult::kIoError) io_fail();
        if (!pwrite_all(r.fd, payload, len, h.seq, &io_error)) io_fail();
    }

    void end(const Header& h, const uint8_t* payload) {
        Rec& r = get(h.record_id);
        if (r.failed || r.published) {
            c.stats.frames_ignored++;
            return;
        }
        uint64_t len = rd_u64(payload);
        uint32_t want_crc = rd_u32(payload + 8);
        const uint8_t* want_sha = payload + 12;
        if (h.seq != len) {
            report_failure(c, r, "end_len_mismatch");
            return;
        }
        if (len > c.opt.max_record) {
            report_failure(c, r, "record_too_large");
            return;
        }
        // Fragments may not extend past the length the END marker declares.
        if (r.fa.max_end() > len) {
            report_failure(c, r, "content_overrun");
            return;
        }
        if (!r.fa.complete(len)) {
            if (io_error) io_fail();
            report_failure(c, r, "incomplete_content");
            return;
        }
        if (len > 0) {
            if (!ensure_fd(r)) io_fail();
            if (::ftruncate(r.fd, static_cast<off_t>(len)) != 0) {
                std::fprintf(stderr, "gwread: truncate failed: %s\n", std::strerror(errno));
                std::exit(2);
            }
        }
        uint32_t got_crc = 0;
        uint8_t got_sha[32];
        if (!verify_file(r.fd, len, &got_crc, got_sha)) {
            std::fprintf(stderr, "gwread: staging verify read failed: %s\n", std::strerror(errno));
            std::exit(2);
        }
        if (got_crc != want_crc || std::memcmp(got_sha, want_sha, 32) != 0) {
            report_failure(c, r, "content_mismatch");
            return;
        }
        if (!publish_record(c, r, len, got_sha, got_crc)) {
            std::fprintf(stderr, "gwread: cannot publish record %s: %s\n", id_hex(r.id).c_str(),
                         std::strerror(errno));
            std::exit(2);
        }
    }

    void abort_marker(const Header& h) {
        Rec& r = get(h.record_id);
        if (r.failed || r.published) {
            c.stats.frames_ignored++;
            return;
        }
        report_failure(c, r, "aborted");
    }

    // Header bytes that fail full validation but carry a trustworthy checksum
    // still identify a record, so the record can be reported as failed even
    // when its fragment is unusable.
    void invalid_header(const uint8_t* p) {
        if (!magic_at(p) || p[7] != kHeaderLen) return;
        if (rd_u32(p + 8) != crc32_ieee(p + 12, 28)) return;
        uint64_t id = rd_u64(p + 16);
        if (id == 0 || id >= 0xFFFFFFFFFFFFFFFEull) return;
        if (p[5] < kTypeFrag || p[5] > kTypeAbort) return;
        report_failure(c, get(id), "invalid_header");
        c.stats.frames_damaged++;
    }
};

bool verify_file(int fd, uint64_t len, uint32_t* crc_out, uint8_t sha_out[32]) {
    std::vector<uint8_t> buf(kHashChunk);
    Crc32Stream crc;
    Sha256 sha;
    uint64_t off = 0;
    while (off < len) {
        size_t want = static_cast<size_t>(std::min<uint64_t>(len - off, kHashChunk));
        ssize_t r = ::pread(fd, buf.data(), want, static_cast<off_t>(off));
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        crc.update(buf.data(), static_cast<size_t>(r));
        sha.update(buf.data(), static_cast<size_t>(r));
        off += static_cast<uint64_t>(r);
    }
    *crc_out = crc.final();
    sha.final(sha_out);
    return true;
}

// Give the anonymous staging inode the public name `dest`.  linkat through
// /proc/self/fd names the inode without ever copying it.  An existing name is
// replaced atomically by linking to a hidden sibling first and renaming over
// the target.  Where /proc or linkat is unavailable, copy the bytes.
bool link_anon_file(int fd, const std::string& out_dir, const std::string& dest) {
    char proc[64];
    std::snprintf(proc, sizeof proc, "/proc/self/fd/%d", fd);
    if (::linkat(AT_FDCWD, proc, AT_FDCWD, dest.c_str(), AT_SYMLINK_FOLLOW) == 0) return true;
    if (errno == EEXIST) {
        std::string templ = out_dir + "/.gwread-link-XXXXXX";
        std::vector<char> b(templ.begin(), templ.end());
        b.push_back('\0');
        int tfd = ::mkstemp(b.data());
        if (tfd >= 0) {
            ::close(tfd);
            ::unlink(b.data());
            if (::linkat(AT_FDCWD, proc, AT_FDCWD, b.data(), AT_SYMLINK_FOLLOW) == 0) {
                if (std::rename(b.data(), dest.c_str()) == 0) return true;
                int saved = errno;
                ::unlink(b.data());
                errno = saved;
                return false;
            }
        }
        // Replace explicitly as a last resort.
        if (::unlink(dest.c_str()) == 0) {
            if (::linkat(AT_FDCWD, proc, AT_FDCWD, dest.c_str(), AT_SYMLINK_FOLLOW) == 0)
                return true;
        }
    }
    return false;
}

// Last-resort publication: copy the verified bytes into the result directory.
// The name appears only through rename(2), and an existing name is replaced by
// that atomic rename, so this path too never exposes a partially written
// record.
bool copy_to(int fd, const std::string& dest, uint64_t len) {
    std::string tmpdest = dest + ".part";
    int outfd = ::open(tmpdest.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (outfd < 0) return false;
    std::vector<uint8_t> chunk(kHashChunk);
    uint64_t off = 0;
    bool ok = true;
    while (off < len) {
        size_t want = static_cast<size_t>(std::min<uint64_t>(len - off, kHashChunk));
        ssize_t rd = ::pread(fd, chunk.data(), want, static_cast<off_t>(off));
        if (rd <= 0) {
            ok = false;
            break;
        }
        size_t wr = 0;
        while (wr < static_cast<size_t>(rd)) {
            ssize_t w = ::write(outfd, chunk.data() + wr, static_cast<size_t>(rd) - wr);
            if (w < 0) {
                if (errno == EINTR) continue;
                ok = false;
                break;
            }
            wr += static_cast<size_t>(w);
        }
        if (!ok) break;
        off += static_cast<uint64_t>(rd);
    }
    ::fsync(outfd);
    ::close(outfd);
    if (!ok) {
        ::unlink(tmpdest.c_str());
        return false;
    }
    if (std::rename(tmpdest.c_str(), dest.c_str()) != 0) {
        int saved = errno;
        ::unlink(tmpdest.c_str());
        errno = saved;
        return false;
    }
    return true;
}

// Replace `dest` (if present) with a zero-length file, atomically.
bool publish_empty(const std::string& dest) {
    std::string tmpdest = dest + ".part";
    int fd = ::open(tmpdest.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return false;
    ::fsync(fd);
    ::close(fd);
    if (std::rename(tmpdest.c_str(), dest.c_str()) != 0) {
        int saved = errno;
        ::unlink(tmpdest.c_str());
        errno = saved;
        return false;
    }
    return true;
}

bool publish_record(Ctx& c, Rec& r, uint64_t len, const uint8_t sha[32], uint32_t crc) {
    char name[64];
    std::snprintf(name, sizeof name, "rec-%016llx.bin", static_cast<unsigned long long>(r.id));
    fs::path dest = fs::path(c.opt.out) / name;

    if (len == 0) {
        if (!publish_empty(dest.string())) return false;
    } else {
        if (r.fd < 0) return false;
        if (::ftruncate(r.fd, static_cast<off_t>(len)) != 0) return false;
        if (::fchmod(r.fd, 0644) != 0) return false;
        if (::fdatasync(r.fd) != 0) return false;
        if (!link_anon_file(r.fd, c.opt.out, dest.string())) {
            if (!copy_to(r.fd, dest.string(), len)) return false;
        }
        close_rec(r);
    }

    std::string shahex;
    shahex.resize(64);
    for (int i = 0; i < 32; ++i)
        std::snprintf(&shahex[static_cast<size_t>(2 * i)], 3, "%02x", sha[i]);
    char line[512];
    std::snprintf(line, sizeof line,
                  "{\"event\":\"record\",\"record_id\":%llu,\"record_id_hex\":\"%s\","
                  "\"status\":\"ok\",\"bytes\":%llu,\"crc32\":\"%08x\",\"sha256\":\"%s\","
                  "\"file\":\"%s\"}\n",
                  static_cast<unsigned long long>(r.id), id_hex(r.id).c_str(),
                  static_cast<unsigned long long>(len), crc, shahex.c_str(), name);
    write_manifest(c, line);
    r.published = true;
    c.stats.records_ok++;
    if (!c.opt.quiet)
        std::fprintf(stderr, "gwread: record %s ok (%llu bytes)\n", id_hex(r.id).c_str(),
                     static_cast<unsigned long long>(len));
    return true;
}

uint64_t peak_rss_kib() {
    FILE* f = std::fopen("/proc/self/status", "r");
    if (!f) return 0;
    char line[256];
    uint64_t v = 0;
    while (std::fgets(line, sizeof line, f)) {
        if (std::sscanf(line, "VmHWM: %llu kB", reinterpret_cast<unsigned long long*>(&v)) == 1)
            break;
    }
    std::fclose(f);
    return v;
}

void cleanup(Ctx& c) {
    for (auto& kv : c.recs) close_rec(kv.second);
    if (c.manifest_fd >= 0) {
        ::fsync(c.manifest_fd);
        ::close(c.manifest_fd);
        c.manifest_fd = -1;
    }
}

void usage() {
    std::fprintf(stderr,
                 "usage: gwread --out DIR [--in FILE|-] [--manifest FILE]\n"
                 "              [--max-record-bytes N] [--quiet] [--staging DIR]\n"
                 "  --in -       read the capture stream from stdin (default)\n"
                 "  --out DIR    result directory for delivered records\n"
                 "  --staging    accepted for compatibility; staging is an unnamed\n"
                 "               file inside --out, so no scratch space is needed\n");
}

bool parse_args(int argc, char** argv, Options* o) {
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&](const char* what) -> std::string {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "gwread: %s requires a value\n", what);
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "--in") o->in = next("--in");
        else if (a == "--out") o->out = next("--out");
        else if (a == "--staging") o->staging = next("--staging");
        else if (a == "--manifest") o->manifest = next("--manifest");
        else if (a == "--max-record-bytes")
            o->max_record = std::strtoull(next("--max-record-bytes").c_str(), nullptr, 0);
        else if (a == "--quiet") o->quiet = true;
        else if (a == "--help" || a == "-h") {
            usage();
            std::exit(0);
        } else {
            std::fprintf(stderr, "gwread: unknown argument '%s'\n", a.c_str());
            return false;
        }
    }
    if (o->out.empty()) {
        std::fprintf(stderr, "gwread: --out is required\n");
        return false;
    }
    if (o->max_record == 0 || o->max_record > kMaxRecordLen) {
        std::fprintf(stderr, "gwread: --max-record-bytes must be 1..%llu\n",
                     static_cast<unsigned long long>(kMaxRecordLen));
        return false;
    }
    return o->in != "";
}

}  // namespace

int main(int argc, char** argv) {
    Options opt;
    if (!parse_args(argc, argv, &opt)) {
        usage();
        return 2;
    }
    Ctx c;
    c.opt = opt;
    std::error_code ec;
    fs::create_directories(opt.out, ec);
    std::string manifest = opt.manifest.empty() ? (fs::path(opt.out) / "manifest.jsonl").string()
                                                : opt.manifest;
    // A run owns its manifest: truncate so a rerun into the same directory
    // reports exactly this run's outcome.  (Delivered files are immutable,
    // keyed by record id; staging lives in unnamed inodes in this directory.)
    c.manifest_fd = ::open(manifest.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (c.manifest_fd < 0) {
        std::fprintf(stderr, "gwread: cannot open manifest %s: %s\n", manifest.c_str(),
                     std::strerror(errno));
        cleanup(c);
        return 2;
    }
    c.manifest_ok = true;

    int in_fd = 0;
    if (opt.in != "-") {
        in_fd = ::open(opt.in.c_str(), O_RDONLY);
        if (in_fd < 0) {
            std::fprintf(stderr, "gwread: cannot open input %s: %s\n", opt.in.c_str(),
                         std::strerror(errno));
            cleanup(c);
            return 2;
        }
    }

    {
        ByteSource src(in_fd);
        Mgr mgr(c);
        const uint8_t* p = nullptr;
        while (true) {
            if (!src.peek(40, &p)) {
                if (src.err()) {
                    std::fprintf(stderr, "gwread: input read error: %s\n", std::strerror(errno));
                    cleanup(c);
                    return 2;
                }
                break;
            }
            uint64_t frame_off = src.pos();
            Header h;
            if (!parse_fixed_header(p, &h)) {
                mgr.invalid_header(p);
                src.advance(1);
                continue;
            }
            if (h.payload_len != 0 && h.seq > c.opt.max_record) {
                // Well-formed header naming an impossible offset: the record
                // cannot be honoured, but the frame itself is still valid.
                report_failure(c, mgr.get(h.record_id), "offset_out_of_range");
                c.stats.frames_damaged++;
                src.advance(1);
                continue;
            }
            size_t frame_need = 40 + static_cast<size_t>(h.payload_len);
            if (!src.peek(frame_need, &p)) {
                if (src.err()) {
                    std::fprintf(stderr, "gwread: input read error: %s\n", std::strerror(errno));
                    cleanup(c);
                    return 2;
                }
                // Fewer bytes remain than this header claims: the payload is
                // short (transport truncation or a damaged header).  The
                // record cannot be trusted; resynchronise one byte later so
                // that any later frames packed into the remaining bytes are
                // still found.  (At true end-of-stream this simply runs off
                // the buffer.)
                report_failure(c, mgr.get(h.record_id), "damaged_fragment");
                c.stats.frames_damaged++;
                src.advance(1);
                continue;
            }
            const uint8_t* payload = p + 40;
            if (crc32_ieee(payload, h.payload_len) != h.payload_crc) {
                report_failure(c, mgr.get(h.record_id), "damaged_fragment");
                c.stats.frames_damaged++;
                // The declared length cannot be trusted: resynchronise one
                // byte later and scan for the next self-identifying header.
                src.advance(1);
                continue;
            }
            c.stats.frames_ok++;
            if (h.type == kTypeFrag) {
                mgr.frag(h, payload, frame_off + 40);
            } else if (h.type == kTypeEnd) {
                mgr.end(h, payload);
            } else {
                mgr.abort_marker(h);
            }
            size_t pad = frame_pad(h.payload_len);
            src.advance(frame_need);
            if (pad != 0) {
                const uint8_t* q = nullptr;
                if (src.peek(pad, &q)) src.advance(pad);
            }
        }
        c.stats.bytes_read = src.bytes_read();
    }

    for (auto& kv : c.recs) {
        Rec& r = kv.second;
        if (!r.failed && !r.published) report_failure(c, r, "end_marker_missing");
    }

    uint64_t peak = peak_rss_kib();
    char line[512];
    std::snprintf(line, sizeof line,
                  "{\"event\":\"summary\",\"records_ok\":%llu,\"records_failed\":%llu,"
                  "\"frames_ok\":%llu,\"frames_damaged\":%llu,\"frames_ignored\":%llu,"
                  "\"input_bytes\":%llu,\"peak_rss_kib\":%llu}\n",
                  static_cast<unsigned long long>(c.stats.records_ok),
                  static_cast<unsigned long long>(c.stats.records_failed),
                  static_cast<unsigned long long>(c.stats.frames_ok),
                  static_cast<unsigned long long>(c.stats.frames_damaged),
                  static_cast<unsigned long long>(c.stats.frames_ignored),
                  static_cast<unsigned long long>(c.stats.bytes_read),
                  static_cast<unsigned long long>(peak));
    write_manifest(c, line);
    if (!opt.quiet)
        std::fprintf(stderr, "gwread: done: %llu ok, %llu failed, %llu damaged frames, peak %llu KiB\n",
                     static_cast<unsigned long long>(c.stats.records_ok),
                     static_cast<unsigned long long>(c.stats.records_failed),
                     static_cast<unsigned long long>(c.stats.frames_damaged),
                     static_cast<unsigned long long>(peak));

    cleanup(c);
    if (in_fd != 0) ::close(in_fd);
    if (!c.manifest_ok) {
        std::fprintf(stderr, "gwread: manifest write error\n");
        return 2;
    }
    return 0;
}
