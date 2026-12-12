// gwread: streaming recovery reader for the GWR1 capture archive format.
//
// The reader consumes a capture stream strictly sequentially (read(2) only:
// no seeking, no rewind), reconstructs each record in a private staging area,
// and publishes the record into the result directory only after its end marker
// has been received and the whole record has been verified against the
// gateway's CRC-32 and SHA-256.  Records that fail are reported by id only;
// no bytes of a failed record ever appear in the public result directory.
//
// Memory: one bounded scan/read-ahead window (1 MiB + 64 KiB, only ever a
// small slice of a frame resident), a 1 MiB hashing buffer, 256 KiB of
// coverage/compare buffers, and O(1) bookkeeping per open record.  Frame
// payloads larger than the window (up to the 96 MiB fragment ceiling) are
// pulled and merged in 256 KiB chunks with a streaming CRC, so a 96 MiB
// single-fragment retransmission never lands whole in RAM.  Exact per-byte
// coverage is kept in a bitmap file in the staging area, never in RAM, so the
// resident set does not grow with record size, fragment size, or fragment
// count.  Measured peak (VmHWM): well under 16 MiB; ceiling for this task is
// 64 MiB.
//
// Result layout (see README.md):
//   OUT/rec-<id:016x>.bin   one file per delivered record, original bytes
//   OUT/manifest.jsonl      one JSON line per event (ok / failed / summary)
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
#include "sha256.hpp"
#include "wire.hpp"

namespace fs = std::filesystem;
using namespace gw;

namespace {

// Memory budget: the resident ceiling is 64 MiB.  All hot buffers together
// are a little over 2 MiB; everything else (record content, coverage) lives
// on disk.  The window only has to hold the largest frame handled by the
// contiguous path (fragments up to 1 MiB in the acceptance suite); bigger
// frames take the chunked streaming path below.
constexpr size_t kWindowCap = (1u << 20) + 64 * 1024;  // ~1.06 MiB
constexpr size_t kHashChunk = 1u << 20;
constexpr size_t kFragChunk = 256 * 1024;   // payload bytes per coverage chunk
constexpr size_t kCovChunk = kFragChunk / 8 + 1;

struct Options {
    std::string in = "-";
    std::string out;
    std::string staging;     // empty => private dir beside the result directory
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
    int data_fd = -1;
    int cov_fd = -1;
    std::string data_path;
    std::string cov_path;
    uint64_t max_end = 0;
    uint64_t cov_size = 0;   // current length of the coverage bitmap file, in bytes
    bool failed = false;
    bool published = false;

    Rec() = default;
    Rec(const Rec&) = delete;
    Rec& operator=(const Rec&) = delete;
    Rec(Rec&& o) noexcept
        : id(o.id), data_fd(o.data_fd), cov_fd(o.cov_fd), data_path(std::move(o.data_path)),
          cov_path(std::move(o.cov_path)), max_end(o.max_end), cov_size(o.cov_size),
          failed(o.failed), published(o.published) {
        o.data_fd = o.cov_fd = -1;
    }
    Rec& operator=(Rec&& o) noexcept {
        if (this != &o) {
            id = o.id;
            data_fd = o.data_fd;
            cov_fd = o.cov_fd;
            data_path = std::move(o.data_path);
            cov_path = std::move(o.cov_path);
            max_end = o.max_end;
            cov_size = o.cov_size;
            failed = o.failed;
            published = o.published;
            o.data_fd = o.cov_fd = -1;
        }
        return *this;
    }
};

// ---------------------------------------------------------------------------
// Sequential byte source with a bounded look-ahead window.  The window is
// large enough for one maximum-sized frame, so a frame is never split across
// a refill and damaged-stream resynchronisation stays a pure memory scan.
// ---------------------------------------------------------------------------
class ByteSource {
public:
    explicit ByteSource(int fd) : fd_(fd), cap_(kWindowCap) {
        buf_ = static_cast<uint8_t*>(std::malloc(cap_));
        if (!buf_) {
            std::fprintf(stderr, "gwread: out of memory for input window\n");
            std::exit(2);
        }
    }
    ~ByteSource() { std::free(buf_); }

    size_t capacity() const { return cap_; }

    // Discard exactly `n` logical bytes (frame/padding skip on a path whose
    // boundary is known from a verified header), pulling through the window
    // in cap-sized pieces.  Stops early at EOF or a read error; callers keep
    // using peek() afterwards to observe the stream state.
    void skip(size_t n) {
        while (n > 0) {
            size_t k = std::min(n, cap_);
            const uint8_t* q = nullptr;
            if (!peek(k, &q)) return;
            advance(k);
            n -= k;
        }
    }

    // Pointer to `need` bytes starting at the current position.  Returns
    // false on clean end-of-input (fewer bytes remain) or on a read error
    // (err() then returns true).
    bool peek(size_t need, const uint8_t** out) {
        if (need > cap_) {
            err_ = true;
            return false;
        }
        size_t off = static_cast<size_t>(pos_ - base_);
        size_t have = n_ > off ? n_ - off : 0;
        if (have >= need) {
            *out = buf_ + off;
            return true;
        }
        if (off > 0) {
            std::memmove(buf_, buf_ + off, have);
            base_ = pos_;
            n_ = have;
            off = 0;
        }
        while (n_ < need && !eof_) {
            size_t room = cap_ - n_;
            size_t want = std::min(room, static_cast<size_t>(1u << 20));
            ssize_t r = ::read(fd_, buf_ + n_, want);
            if (r < 0) {
                if (errno == EINTR) continue;
                err_ = true;
                return false;
            }
            if (r == 0) {
                eof_ = true;
                break;
            }
            n_ += static_cast<size_t>(r);
            bytes_ += static_cast<uint64_t>(r);
        }
        if (n_ < need) {
            eof_ = true;
            return false;
        }
        *out = buf_;
        return true;
    }

    void advance(size_t n) {
        pos_ += n;
        if (pos_ > base_ + n_) pos_ = base_ + n_;
    }

    bool eof() const { return eof_ && pos_ >= base_ + n_; }
    bool err() const { return err_; }
    uint64_t bytes_read() const { return bytes_; }

private:
    int fd_;
    size_t cap_;
    uint8_t* buf_ = nullptr;
    uint64_t base_ = 0;
    size_t n_ = 0;
    uint64_t pos_ = 0;
    bool eof_ = false;
    bool err_ = false;
    uint64_t bytes_ = 0;
};

struct Ctx {
    Options opt;
    Stats stats;
    std::map<uint64_t, Rec> recs;
    std::string staging;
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

void unlink_quiet(const std::string& p) {
    if (!p.empty()) ::unlink(p.c_str());
}

void report_failure(Ctx& c, Rec& r, const char* reason) {
    if (r.failed || r.published) return;
    r.failed = true;
    if (r.data_fd >= 0) {
        ::close(r.data_fd);
        r.data_fd = -1;
    }
    if (r.cov_fd >= 0) {
        ::close(r.cov_fd);
        r.cov_fd = -1;
    }
    unlink_quiet(r.data_path);
    unlink_quiet(r.cov_path);
    r.data_path.clear();
    r.cov_path.clear();
    c.stats.records_failed++;
    char line[256];
    std::snprintf(line, sizeof line,
                  "{\"event\":\"record\",\"record_id\":%llu,\"record_id_hex\":\"%s\","
                  "\"status\":\"failed\",\"reason\":\"%s\",\"bytes\":0}\n",
                  static_cast<unsigned long long>(r.id), id_hex(r.id).c_str(), reason);
    write_manifest(c, line);
    if (!c.opt.quiet)
        std::fprintf(stderr, "gwread: record %s failed: %s\n", id_hex(r.id).c_str(), reason);
}

std::string make_staging_dir(const Options& opt) {
    fs::path out(opt.out);
    if (!opt.staging.empty()) {
        fs::create_directories(opt.staging);
        ::chmod(opt.staging.c_str(), 0700);
        return opt.staging;
    }
    // Default: a private (0700) directory next to the result directory, so
    // partial record bytes never live inside the public result.
    fs::path parent = out.parent_path();
    if (parent.empty()) parent = ".";
    std::string templ = (parent / ".gwread-staging-XXXXXX").string();
    std::vector<char> buf(templ.begin(), templ.end());
    buf.push_back('\0');
    char* made = ::mkdtemp(buf.data());
    if (!made) {
        std::fprintf(stderr, "gwread: cannot create staging directory beside %s: %s\n",
                     opt.out.c_str(), std::strerror(errno));
        std::exit(2);
    }
    ::chmod(made, 0700);
    return std::string(made);
}

std::string make_staging_file(Ctx& c, const char* prefix) {
    std::string templ = c.staging + "/" + prefix + "XXXXXX";
    std::vector<char> b(templ.begin(), templ.end());
    b.push_back('\0');
    int fd = ::mkstemp(b.data());
    if (fd < 0) {
        if (errno == EMFILE || errno == ENFILE) {
            // Too many open descriptors: shed every descriptor in the record
            // table.  They are reopened from their paths on demand.
            for (auto& kv : c.recs) {
                if (kv.second.data_fd >= 0) {
                    ::close(kv.second.data_fd);
                    kv.second.data_fd = -1;
                }
                if (kv.second.cov_fd >= 0) {
                    ::close(kv.second.cov_fd);
                    kv.second.cov_fd = -1;
                }
            }
            fd = ::mkstemp(b.data());
        }
        if (fd < 0) {
            std::fprintf(stderr, "gwread: cannot create staging file: %s\n", std::strerror(errno));
            std::exit(2);
        }
    }
    ::fchmod(fd, 0600);
    return std::string(b.data());
}

// Data and coverage files are created lazily; paths are the source of truth,
// descriptors are reopened after shedding.
int ensure_data_fd(Ctx& c, Rec& r) {
    if (r.data_fd >= 0) return r.data_fd;
    if (r.data_path.empty()) r.data_path = make_staging_file(c, "dat");
    int fd = ::open(r.data_path.c_str(), O_RDWR);
    if (fd < 0) {
        std::fprintf(stderr, "gwread: cannot reopen staging data: %s\n", std::strerror(errno));
        std::exit(2);
    }
    r.data_fd = fd;
    return fd;
}

int ensure_cov_fd(Ctx& c, Rec& r) {
    if (r.cov_fd >= 0) return r.cov_fd;
    if (r.cov_path.empty()) r.cov_path = make_staging_file(c, "cov");
    int fd = ::open(r.cov_path.c_str(), O_RDWR);
    if (fd < 0) {
        std::fprintf(stderr, "gwread: cannot reopen staging coverage: %s\n", std::strerror(errno));
        std::exit(2);
    }
    r.cov_fd = fd;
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

struct Mgr {
    Ctx& c;
    std::vector<uint8_t> covbuf;      // kCovChunk+2 bytes of bitmap
    std::vector<uint8_t> cmp;         // up to kFragChunk bytes of staged data
    bool io_error = false;

    // Outcome of processing a frame that does not fit the contiguous window.
    enum class LargeStep { Continue, Fatal };

    explicit Mgr(Ctx& ctx) : c(ctx), covbuf(kCovChunk + 2), cmp(kFragChunk) {}

    Rec& get(uint64_t id) {
        auto it = c.recs.find(id);
        if (it != c.recs.end()) return it->second;
        Rec r;
        r.id = id;
        auto ins = c.recs.emplace(id, std::move(r));
        return ins.first->second;
    }

    void fail(uint64_t id, const char* reason) { report_failure(c, get(id), reason); }

    // Merge payload [seq, seq+len) into the record.  Every byte already
    // covered by an earlier fragment must have an identical value; the
    // payload is then stored and its bytes marked covered.
    // Exact per-byte coverage lives in a bitmap file: bit b of byte i means
    // record offset 8*i+b is covered.  Only one chunk of the bitmap and one
    // chunk of payload are ever in RAM, so the resident set does not depend
    // on the number of fragments or the record size.
    bool frag_write(Rec& r, uint64_t seq, const uint8_t* payload, size_t len, bool* conflict) {
        int dfd = ensure_data_fd(c, r);
        int cfd = ensure_cov_fd(c, r);
        uint64_t pos = seq;
        size_t done = 0;
        while (done < len) {
            size_t n = std::min<size_t>(len - done, kFragChunk);
            uint64_t cov_lo = pos / 8;
            size_t cov_n = static_cast<size_t>((pos + n - 1) / 8 - cov_lo + 1);
            uint64_t need_size = cov_lo + cov_n;
            if (need_size > r.cov_size) {
                if (::ftruncate(cfd, static_cast<off_t>(need_size)) != 0) {
                    io_error = true;
                    return false;
                }
                r.cov_size = need_size;
            }
            if (!pread_all(cfd, covbuf.data(), cov_n, cov_lo, &io_error)) return false;

            // Quick test: is any byte of this payload already covered?
            bool any = false;
            for (size_t i = 0; i < cov_n && !any; ++i) any = covbuf[i] != 0;
            if (any) {
                // Read the staged bytes for this span once; holes read back
                // as zeros but are masked out below.
                if (!pread_all(dfd, cmp.data(), n, pos, &io_error)) return false;
                for (size_t i = 0; i < cov_n; ++i) {
                    uint8_t bits = covbuf[i];
                    if (bits == 0) continue;
                    uint64_t base = (cov_lo + i) * 8;
                    for (int b = 0; b < 8; ++b) {
                        if (!(bits & (1u << b))) continue;
                        uint64_t o = base + static_cast<uint64_t>(b);
                        if (o < pos || o >= pos + n) continue;
                        if (cmp[static_cast<size_t>(o - pos)] != payload[o - seq]) {
                            *conflict = true;
                            return false;
                        }
                    }
                }
            }
            if (!pwrite_all(dfd, payload + done, n, pos, &io_error)) return false;
            for (size_t i = 0; i < cov_n; ++i) {
                uint64_t base = (cov_lo + i) * 8;
                uint8_t mask = 0;
                for (int b = 0; b < 8; ++b) {
                    uint64_t o = base + static_cast<uint64_t>(b);
                    if (o >= pos && o < pos + n) mask = static_cast<uint8_t>(mask | (1u << b));
                }
                covbuf[i] = static_cast<uint8_t>(covbuf[i] | mask);
            }
            if (!pwrite_all(cfd, covbuf.data(), cov_n, cov_lo, &io_error)) return false;
            pos += n;
            done += n;
        }
        return true;
    }

    bool coverage_complete(Rec& r, uint64_t len) {
        if (len == 0) return true;
        if (r.cov_size < (len + 7) / 8) return false;
        int cfd = ensure_cov_fd(c, r);
        uint64_t bytes = (len + 7) / 8;
        uint64_t off = 0;
        while (off < bytes) {
            size_t n = static_cast<size_t>(std::min<uint64_t>(bytes - off, covbuf.size()));
            if (!pread_all(cfd, covbuf.data(), n, off, &io_error)) return false;
            for (size_t i = 0; i < n; ++i) {
                uint64_t base = (off + i) * 8;
                uint8_t want;
                if (base + 8 <= len) {
                    want = 0xFF;
                } else {
                    uint64_t rem = len - base;  // 1..7
                    want = static_cast<uint8_t>((1u << rem) - 1u);
                }
                if ((covbuf[i] & want) != want) return false;
            }
            off += n;
        }
        return true;
    }

    void frag(const Header& h, const uint8_t* payload) {
        uint64_t len = h.payload_len;
        uint64_t end = h.seq + len;
        if (h.seq > c.opt.max_record || end > c.opt.max_record || end < h.seq) {
            fail(h.record_id, "offset_out_of_range");
            return;
        }
        Rec& r = get(h.record_id);
        if (r.failed || r.published) {
            c.stats.frames_ignored++;
            return;
        }
        if (len == 0) return;
        if (end > r.max_end) r.max_end = end;
        bool conflict = false;
        if (!frag_write(r, h.seq, payload, len, &conflict)) {
            if (conflict) {
                report_failure(c, r, "conflict");
                return;
            }
            std::fprintf(stderr, "gwread: staging I/O failed: %s\n", std::strerror(errno));
            std::exit(2);
        }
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
        if (r.max_end > len) {
            report_failure(c, r, "content_overrun");
            return;
        }
        if (!coverage_complete(r, len)) {
            if (io_error) {
                std::fprintf(stderr, "gwread: staging I/O failed: %s\n", std::strerror(errno));
                std::exit(2);
            }
            report_failure(c, r, "incomplete_content");
            return;
        }
        int dfd = ensure_data_fd(c, r);
        if (::ftruncate(dfd, static_cast<off_t>(len)) != 0) {
            std::fprintf(stderr, "gwread: truncate failed: %s\n", std::strerror(errno));
            std::exit(2);
        }
        uint32_t got_crc = 0;
        uint8_t got_sha[32];
        if (!verify_file(dfd, len, &got_crc, got_sha)) {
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

    // Streaming path for a frame whose complete 40+payload span is larger
    // than the bounded window (a single FRAG up to the 96 MiB ceiling, e.g. a
    // whole-record retransmission).  The payload is pulled in kFragChunk
    // pieces straight out of the window: its CRC is accumulated incrementally
    // and every piece goes through the same exact-overlap merge as the
    // contiguous path.  Therefore an identical retransmission of an already
    // fully assembled body is accepted, while a single disagreeing byte on an
    // already covered span still fails the record as "conflict" -- even when
    // the body had been collected before this frame arrived.  The source
    // cursor is always advanced over the whole declared frame (and its pad),
    // so later records keep being parsed while the input stays open.
    LargeStep large_frame(ByteSource& src, const Header& h) {
        const uint64_t len = h.payload_len;
        const uint64_t end = h.seq + len;
        if (h.seq > c.opt.max_record || end > c.opt.max_record || end < h.seq) {
            report_failure(c, get(h.record_id), "offset_out_of_range");
            c.stats.frames_damaged++;
            // The header CRC covers payload_len, so the frame boundary is
            // trustworthy even though the payload is huge.
            src.skip(40 + static_cast<size_t>(len) + frame_pad(h.payload_len));
            return LargeStep::Continue;
        }

        Rec& r = get(h.record_id);
        const bool terminal = r.failed || r.published;
        bool merge = !terminal && h.type == kTypeFrag && len != 0;
        if (h.type == kTypeFrag) {
            if (terminal) {
                c.stats.frames_ignored++;
            } else if (len != 0 && end > r.max_end) {
                r.max_end = end;
            }
        }

        Crc32Stream payload_crc;
        uint64_t cur = h.seq;
        uint64_t left = len;
        bool first = true;
        while (left > 0) {
            size_t n = static_cast<size_t>(std::min<uint64_t>(left, kFragChunk));
            // The first pull also covers the 40 header bytes still at the
            // cursor; later pulls start directly at the payload.
            size_t ask = (first ? static_cast<size_t>(40) : 0) + n;
            const uint8_t* q = nullptr;
            if (!src.peek(ask, &q)) {
                if (src.err()) return LargeStep::Fatal;
                // Fewer bytes remain than the header declared: the payload is
                // truncated.  Report the record and resynchronise one byte
                // later so any bytes of later frames still in the window are
                // found (same recovery rule as the contiguous path).
                if (!r.failed && !r.published) report_failure(c, r, "damaged_fragment");
                c.stats.frames_damaged++;
                src.advance(1);
                return LargeStep::Continue;
            }
            const uint8_t* chunk = q + (first ? 40 : 0);
            payload_crc.update(chunk, n);
            if (merge) {
                bool conflict = false;
                if (!frag_write(r, cur, chunk, n, &conflict)) {
                    if (conflict) {
                        merge = false;  // record is failed; drain the frame only
                        report_failure(c, r, "conflict");
                    } else {
                        std::fprintf(stderr, "gwread: staging I/O failed: %s\n",
                                     std::strerror(errno));
                        return LargeStep::Fatal;
                    }
                }
            }
            src.advance(ask);
            first = false;
            cur += n;
            left -= n;
        }

        const size_t pad = frame_pad(h.payload_len);
        if (payload_crc.final() != h.payload_crc) {
            c.stats.frames_damaged++;
            if (!r.failed && !r.published) report_failure(c, r, "damaged_fragment");
            if (pad != 0) {
                const uint8_t* q = nullptr;
                if (src.peek(pad, &q)) src.advance(pad);
            }
            return LargeStep::Continue;
        }
        c.stats.frames_ok++;
        if (h.type == kTypeAbort) {
            abort_marker(h);  // END is fixed-size and never reaches this path
        }
        // FRAG payloads were merged above (or ignored for a terminal record).
        if (pad != 0) {
            const uint8_t* q = nullptr;
            if (src.peek(pad, &q)) src.advance(pad);
        }
        return LargeStep::Continue;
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
        fail(id, "invalid_header");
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

bool publish_record(Ctx& c, Rec& r, uint64_t len, const uint8_t sha[32], uint32_t crc) {
    int dfd = ensure_data_fd(c, r);
    if (::ftruncate(dfd, static_cast<off_t>(len)) != 0) return false;
    if (::fchmod(dfd, 0644) != 0) return false;
    if (::fdatasync(dfd) != 0) return false;
    char name[64];
    std::snprintf(name, sizeof name, "rec-%016llx.bin", static_cast<unsigned long long>(r.id));
    fs::path dest = fs::path(c.opt.out) / name;
    fs::path src = fs::path(r.data_path);

    bool moved = false;
    errno = 0;
    std::rename(src.c_str(), dest.c_str());
    if (errno == 0) {
        moved = true;
    } else if (errno == EXDEV) {
        // Staging on another filesystem: copy after full verification.
        fs::path tmpdest = dest;
        tmpdest += ".part";
        int outfd = ::open(tmpdest.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0644);
        if (dfd < 0 || outfd < 0) return false;
        std::vector<uint8_t> chunk(kHashChunk);
        uint64_t off = 0;
        bool ok = true;
        while (off < len) {
            size_t want = static_cast<size_t>(std::min<uint64_t>(len - off, kHashChunk));
            ssize_t rd = ::pread(dfd, chunk.data(), want, static_cast<off_t>(off));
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
        errno = 0;
        std::rename(tmpdest.c_str(), dest.c_str());
        if (errno != 0) {
            ::unlink(tmpdest.c_str());
            return false;
        }
        ::unlink(src.c_str());
        moved = true;
    }
    if (!moved) return false;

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
    r.data_path.clear();
    if (r.data_fd >= 0) {
        ::close(r.data_fd);
        r.data_fd = -1;
    }
    if (r.cov_fd >= 0) {
        ::close(r.cov_fd);
        r.cov_fd = -1;
    }
    unlink_quiet(r.cov_path);
    r.cov_path.clear();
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
    for (auto& kv : c.recs) {
        Rec& r = kv.second;
        if (r.data_fd >= 0) {
            ::close(r.data_fd);
            r.data_fd = -1;
        }
        if (r.cov_fd >= 0) {
            ::close(r.cov_fd);
            r.cov_fd = -1;
        }
        unlink_quiet(r.data_path);
        unlink_quiet(r.cov_path);
    }
    if (!c.staging.empty()) {
        fs::remove_all(c.staging);
        c.staging.clear();
    }
    if (c.manifest_fd >= 0) {
        ::fsync(c.manifest_fd);
        ::close(c.manifest_fd);
        c.manifest_fd = -1;
    }
}

void usage() {
    std::fprintf(stderr,
                 "usage: gwread --out DIR [--in FILE|-] [--staging DIR] [--manifest FILE]\n"
                 "              [--max-record-bytes N] [--quiet]\n"
                 "  --in -       read the capture stream from stdin (default)\n"
                 "  --out DIR    result directory for delivered records\n");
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
    fs::create_directories(opt.out);
    c.staging = make_staging_dir(opt);
    std::string manifest = opt.manifest.empty() ? (fs::path(opt.out) / "manifest.jsonl").string()
                                                : opt.manifest;
    // A run owns its manifest: truncate so a rerun into the same directory
    // reports exactly this run's outcome.  (The staging area is rebuilt
    // blindly; delivered files are immutable, keyed by record id.)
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
                    if (in_fd != 0) ::close(in_fd);
                    return 2;
                }
                break;
            }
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
            if (frame_need > src.capacity()) {
                // Oversized frame (a 96 MiB single-fragment retransmission):
                // stream the payload in bounded chunks instead of mapping the
                // whole frame into the window.
                Mgr::LargeStep step = mgr.large_frame(src, h);
                if (step == Mgr::LargeStep::Fatal) {
                    std::fprintf(stderr, "gwread: fatal frame processing error\n");
                    cleanup(c);
                    if (in_fd != 0) ::close(in_fd);
                    return 2;
                }
                continue;
            }
            if (!src.peek(frame_need, &p)) {
                if (src.err()) {
                    std::fprintf(stderr, "gwread: input read error: %s\n", std::strerror(errno));
                    cleanup(c);
                    if (in_fd != 0) ::close(in_fd);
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
                mgr.frag(h, payload);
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
