// gwgen: reference generator for the GWR1/GWR2 capture archive formats.
//
// GWR2 (version 2) is the default output; every command that emits ordinary
// frames accepts --version 1 to produce GWR1 instead.  retr/retrend exist
// only for GWR2.
//
// Modes:
//
//   gwgen make --out FILE [--interleave] [--fragment-max N] [--seed N]
//              [--id N] [--open-ids N,M,...] [--version 1|2]
//              LEN[:NAME] LEN[:NAME] ...
//       Writes the capture stream to FILE ("-" = stdout) and, for specs that
//       name a file, the original record bytes to that file.  Record bytes are
//       deterministic: splitmix64(seed, record_id, offset).  Records whose id
//       is listed by --open-ids get no END frame (they stay "in progress").
//
//   gwgen end --out FILE --record LEN --id N [--sha HEX] [--crc N] [--version]
//       Appends a single END frame (used by fault-injection experiments).
//
//   gwgen frag --out FILE --id N --seq OFF --len L [--crc N] [--pad N]
//              [--seed N] [--fill HEXBYTES] [--version]
//       Appends a single FRAG frame.  With --fill, payload is that literal hex
//       string instead of synthetic bytes (used for conflict/overlap tests).
//
//   gwgen retr --out FILE --id N --retr-id R --seq OFF --len L
//              [--seed N] [--fill HEXBYTES]
//       Appends one chunk (GWR2) of numbered retransmission R.
//
//   gwgen retrend --out FILE --id N --retr-id R [--abort] [--seq OFF]
//       Appends the GWR2 terminator of numbered retransmission R.
//
//   gwgen abort --out FILE --id N [--text S] [--version]
//       Appends an ABORT frame.
//
//   gwgen dump FILE
//       Prints one JSON line per frame, for debugging.
//
//   gwgen selftest
//       Checks that fragment payloads are exact slices of the whole-record
//       byte stream and that the END digest matches it.

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

#include "crc32.hpp"
#include "sha256.hpp"
#include "wire.hpp"

using namespace gw;

namespace {

uint64_t mix(uint64_t x) {
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    x = x ^ (x >> 31);
    return x;
}

// Deterministic original bytes for record `rec`, byte offset `off`.
uint64_t record_word(uint64_t seed, uint64_t rec, uint64_t off) {
    uint64_t x = mix(seed * 0x9E3779B97F4A7C15ull + rec * 0xD1B54A32D192ED03ull + off / 8);
    x ^= (off % 8) * 0x0101010101010101ull;
    return x;
}

void fill_record(uint64_t seed, uint64_t rec, uint8_t* dst, uint64_t off, size_t len) {
    // Each byte is a pure function of its absolute offset, so a fragment can
    // be generated directly without aligning to word boundaries.
    size_t done = 0;
    while (done < len) {
        uint64_t o = off + done;
        uint64_t w = record_word(seed, rec, o & ~7ull);
        dst[done] = static_cast<uint8_t>(w >> (8 * (o & 7)));
        ++done;
    }
}
std::vector<uint8_t> payload_for(uint64_t seed, uint64_t rec, uint64_t seq, uint32_t len) {
    std::vector<uint8_t> v(len);
    if (len) fill_record(seed, rec, v.data(), seq, len);
    return v;
}

void hash_record(uint64_t seed, uint64_t rec, uint64_t len, uint32_t* crc_out, uint8_t sha_out[32]) {
    std::vector<uint8_t> buf(1u << 20);
    uint64_t off = 0;
    Crc32Stream crc;
    Sha256 sha;
    while (off < len) {
        uint64_t n = std::min<uint64_t>(len - off, buf.size());
        fill_record(seed, rec, buf.data(), off, static_cast<size_t>(n));
        crc.update(buf.data(), static_cast<size_t>(n));
        sha.update(buf.data(), static_cast<size_t>(n));
        off += n;
    }
    *crc_out = crc.final();
    sha.final(sha_out);
}

void emit_header(std::vector<uint8_t>& out, uint8_t type, uint64_t rec, uint64_t seq,
                 uint32_t payload_len, uint32_t payload_crc, uint8_t version = kVersion2,
                 uint32_t retr_id = 0) {
    uint8_t h[40];
    std::memset(h, 0, sizeof h);
    h[0] = kMagic0;
    h[1] = kMagic1;
    h[2] = kMagic2R1;
    h[3] = version == kVersion2 ? kMagic3V2 : kMagic3V1;
    h[4] = version;
    h[5] = type;
    h[7] = kHeaderLen;
    h[12] = static_cast<uint8_t>(payload_len);
    h[13] = static_cast<uint8_t>(payload_len >> 8);
    h[14] = static_cast<uint8_t>(payload_len >> 16);
    h[15] = static_cast<uint8_t>(payload_len >> 24);
    for (int i = 0; i < 8; ++i) h[16 + i] = static_cast<uint8_t>(rec >> (8 * i));
    for (int i = 0; i < 8; ++i) h[24 + i] = static_cast<uint8_t>(seq >> (8 * i));
    h[32] = static_cast<uint8_t>(payload_crc);
    h[33] = static_cast<uint8_t>(payload_crc >> 8);
    h[34] = static_cast<uint8_t>(payload_crc >> 16);
    h[35] = static_cast<uint8_t>(payload_crc >> 24);
    h[36] = static_cast<uint8_t>(retr_id);
    h[37] = static_cast<uint8_t>(retr_id >> 8);
    h[38] = static_cast<uint8_t>(retr_id >> 16);
    h[39] = static_cast<uint8_t>(retr_id >> 24);
    uint32_t hc = crc32_ieee(h + 12, 28);
    h[8] = static_cast<uint8_t>(hc);
    h[9] = static_cast<uint8_t>(hc >> 8);
    h[10] = static_cast<uint8_t>(hc >> 16);
    h[11] = static_cast<uint8_t>(hc >> 24);
    out.insert(out.end(), h, h + 40);
}

struct Out {
    std::string path;
    FILE* f = nullptr;
    bool stdio = false;
    int fd = -1;
    bool append = true;

    void open() {
        if (path == "-") {
            stdio = true;
            return;
        }
        fd = ::open(path.c_str(), O_WRONLY | O_CREAT | (append ? O_APPEND : O_TRUNC), 0644);
        if (fd < 0) {
            std::perror(path.c_str());
            std::exit(2);
        }
        stdio = false;
    }

    void write_bytes(const std::vector<uint8_t>& b) {
        if (stdio) {
            size_t done = 0;
            while (done < b.size()) {
                ssize_t w = ::write(1, b.data() + done, b.size() - done);
                if (w <= 0) {
                    std::perror("stdout");
                    std::exit(2);
                }
                done += static_cast<size_t>(w);
            }
            return;
        }
        size_t done = 0;
        while (done < b.size()) {
            ssize_t w = ::write(fd, b.data() + done, b.size() - done);
            if (w < 0) {
                if (errno == EINTR) continue;
                std::perror(path.c_str());
                std::exit(2);
            }
            done += static_cast<size_t>(w);
        }
    }

    void close() {
        if (fd >= 0) ::close(fd);
        fd = -1;
    }
};

void emit_frag(Out& out, uint64_t rec, uint64_t seq, const std::vector<uint8_t>& payload,
               uint8_t version = kVersion2) {
    std::vector<uint8_t> b;
    uint32_t crc = crc32_ieee(payload.data(), payload.size());
    emit_header(b, kTypeFrag, rec, seq, static_cast<uint32_t>(payload.size()), crc, version);
    b.insert(b.end(), payload.begin(), payload.end());
    size_t pad = frame_pad(static_cast<uint32_t>(payload.size()));
    b.insert(b.end(), pad, 0);
    out.write_bytes(b);
}

// One chunk of a numbered retransmission (version 2 only).
void emit_retr(Out& out, uint64_t rec, uint32_t retr_id, uint64_t seq,
               const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> b;
    uint32_t crc = crc32_ieee(payload.data(), payload.size());
    emit_header(b, kTypeRetr, rec, seq, static_cast<uint32_t>(payload.size()), crc,
                kVersion2, retr_id);
    b.insert(b.end(), payload.begin(), payload.end());
    size_t pad = frame_pad(static_cast<uint32_t>(payload.size()));
    b.insert(b.end(), pad, 0);
    out.write_bytes(b);
}

// Terminator of a numbered retransmission: status 0 complete, 1 aborted.
void emit_retr_end(Out& out, uint64_t rec, uint32_t retr_id, uint32_t status, uint64_t seq) {
    uint8_t p[kRetrEndPayloadLen];
    for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>(retr_id >> (8 * i));
    for (int i = 0; i < 4; ++i) p[4 + i] = static_cast<uint8_t>(status >> (8 * i));
    for (int i = 0; i < 8; ++i) p[8 + i] = static_cast<uint8_t>(seq >> (8 * i));
    std::vector<uint8_t> b;
    emit_header(b, kTypeRetrEnd, rec, seq, kRetrEndPayloadLen,
                crc32_ieee(p, kRetrEndPayloadLen), kVersion2, retr_id);
    b.insert(b.end(), p, p + kRetrEndPayloadLen);
    size_t pad = frame_pad(kRetrEndPayloadLen);
    b.insert(b.end(), pad, 0);
    out.write_bytes(b);
}

void emit_end(Out& out, uint64_t rec, uint64_t len, uint32_t crc, const uint8_t sha[32],
              uint8_t version = kVersion2) {
    uint8_t p[kEndPayloadLen];
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(len >> (8 * i));
    for (int i = 0; i < 4; ++i) p[8 + i] = static_cast<uint8_t>(crc >> (8 * i));
    std::memcpy(p + 12, sha, 32);
    std::vector<uint8_t> b;
    emit_header(b, kTypeEnd, rec, len, kEndPayloadLen, crc32_ieee(p, kEndPayloadLen), version);
    b.insert(b.end(), p, p + kEndPayloadLen);
    size_t pad = frame_pad(kEndPayloadLen);
    b.insert(b.end(), pad, 0);
    out.write_bytes(b);
}

void emit_abort(Out& out, uint64_t rec, const std::string& text,
                uint8_t version = kVersion2) {
    std::vector<uint8_t> p(text.begin(), text.end());
    std::vector<uint8_t> b;
    emit_header(b, kTypeAbort, rec, 0, static_cast<uint32_t>(p.size()),
                crc32_ieee(p.data(), p.size()), version);
    b.insert(b.end(), p.begin(), p.end());
    size_t pad = frame_pad(static_cast<uint32_t>(p.size()));
    b.insert(b.end(), pad, 0);
    out.write_bytes(b);
}

uint64_t parse_u64(const char* s) {
    // Accepts plain integers and K/M/G suffixes (powers of 1024).
    uint64_t v = std::strtoull(s, nullptr, 0);
    size_t n = std::strlen(s);
    if (n == 0) return v;
    switch (s[n - 1]) {
        case 'k': case 'K': return v << 10;
        case 'm': case 'M': return v << 20;
        case 'g': case 'G': return v << 30;
        default: return v;
    }
}

int cmd_make(int argc, char** argv) {
    std::string outpath = "-";
    std::vector<std::string> specargs;
    bool interleave = false;
    uint64_t frag_max = 1u << 20;
    uint64_t seed = 1;
    uint64_t next_id = 1;
    uint8_t version = kVersion2;
    std::vector<uint64_t> open_ids;
    for (int i = 0; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--out") outpath = argv[++i];
        else if (a == "--interleave") interleave = true;
        else if (a == "--fragment-max") frag_max = parse_u64(argv[++i]);
        else if (a == "--seed") seed = parse_u64(argv[++i]);
        else if (a == "--id") next_id = parse_u64(argv[++i]);
        else if (a == "--version") version = static_cast<uint8_t>(parse_u64(argv[++i]));
        else if (a == "--open-ids") {
            std::string list = argv[++i];
            size_t p = 0;
            while (p <= list.size()) {
                size_t q = list.find(',', p);
                if (q == std::string::npos) q = list.size();
                open_ids.push_back(parse_u64(list.substr(p, q - p).c_str()));
                p = q + 1;
            }
        }
        else specargs.push_back(a);
    }
    auto is_open = [&](uint64_t id) {
        for (uint64_t x : open_ids) if (x == id) return true;
        return false;
    };
    struct Spec {
        uint64_t id, len;
        std::string file;
    };
    std::vector<Spec> specs;
    for (const std::string& a : specargs) {
        Spec s;
        s.id = next_id++;
        s.file.clear();
        std::string spec = a;
        size_t colon = spec.find(':');
        if (colon != std::string::npos) {
            s.file = spec.substr(colon + 1);
            spec = spec.substr(0, colon);
        }
        s.len = parse_u64(spec.c_str());
        if (s.len > kMaxRecordLen) {
            std::fprintf(stderr, "gwgen: record %s too large\n", a.c_str());
            return 2;
        }
        specs.push_back(s);
    }
    if (specs.empty()) {
        std::fprintf(stderr, "gwgen: no records requested\n");
        return 2;
    }
    if (version != kVersion1 && version != kVersion2) {
        std::fprintf(stderr, "gwgen: --version must be 1 or 2\n");
        return 2;
    }
    // Original bytes on disk first.
    for (const Spec& s : specs) {
        if (s.file.empty()) continue;
        std::vector<uint8_t> buf(1u << 20);
        int fd = ::open(s.file.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) {
            std::perror(s.file.c_str());
            return 2;
        }
        uint64_t off = 0;
        while (off < s.len) {
            uint64_t n = std::min<uint64_t>(s.len - off, buf.size());
            fill_record(seed, s.id, buf.data(), off, static_cast<size_t>(n));
            size_t done = 0;
            while (done < n) {
                ssize_t w = ::write(fd, buf.data() + done, static_cast<size_t>(n - done));
                if (w < 0) {
                    if (errno == EINTR) continue;
                    std::perror(s.file.c_str());
                    return 2;
                }
                done += static_cast<size_t>(w);
            }
            off += n;
        }
        ::close(fd);
    }

    // Fragment plan per record.
    struct Frag {
        uint64_t rec, seq, len;
    };
    std::vector<Frag> frags;
    // The fragment plan depends only on (record id, length), never on the
    // order specs were listed, so two invocations agree byte-for-byte.
    for (const Spec& s : specs) {
        std::mt19937_64 rng(mix(seed * 0x2545F4914F6CDD1Dull + s.id * 32 + s.len));
        uint64_t off = 0;
        while (off < s.len) {
            uint64_t maxpiece = std::min<uint64_t>(frag_max, s.len - off);
            uint64_t n = 1 + rng() % maxpiece;
            frags.push_back(Frag{s.id, off, n});
            off += n;
        }
    }
    Out out;
    out.path = outpath;
    out.append = false;  // `make` produces a complete stream
    out.open();
    size_t produced = 0;
    if (!interleave) {
        for (size_t k = 0; k < specs.size(); ++k) {
            while (produced < frags.size() && frags[produced].rec == specs[k].id) {
                emit_frag(out, frags[produced].rec, frags[produced].seq,
                          payload_for(seed, frags[produced].rec, frags[produced].seq,
                                      static_cast<uint32_t>(frags[produced].len)), version);
                ++produced;
            }
            if (!is_open(specs[k].id)) {
                uint32_t crc;
                uint8_t sha[32];
                hash_record(seed, specs[k].id, specs[k].len, &crc, sha);
                emit_end(out, specs[k].id, specs[k].len, crc, sha, version);
            }
        }
    } else {
        // Round-robin: one fragment from each unfinished record per turn,
        // starting at a random record so that END markers are not all at the
        // very end of the stream.
        std::vector<std::vector<size_t>> queue(specs.size());
        for (size_t f = 0; f < frags.size(); ++f)
            for (size_t k = 0; k < specs.size(); ++k)
                if (specs[k].id == frags[f].rec) queue[k].push_back(f);
        std::mt19937_64 order(mix(seed * 0x9E3779B97F4A7C15ull + specs.size()));
        size_t router = specs.empty() ? 0 : order() % specs.size();
        bool more = true;
        while (more) {
            more = false;
            for (size_t n = 0; n < specs.size(); ++n) {
                size_t k = (router + n) % specs.size();
                if (queue[k].empty()) continue;
                size_t f = queue[k].front();
                queue[k].erase(queue[k].begin());
                emit_frag(out, frags[f].rec, frags[f].seq,
                          payload_for(seed, frags[f].rec, frags[f].seq,
                                      static_cast<uint32_t>(frags[f].len)), version);
                more = true;
                if (queue[k].empty() && !is_open(specs[k].id)) {
                    uint32_t crc;
                    uint8_t sha[32];
                    hash_record(seed, specs[k].id, specs[k].len, &crc, sha);
                    emit_end(out, specs[k].id, specs[k].len, crc, sha, version);
                }
            }
        }
    }
    out.close();
    return 0;
}

int cmd_frag(int argc, char** argv) {
    std::string outpath = "-";
    uint64_t rec = 0, seq = 0;
    uint64_t len = 0;
    uint64_t seed = 1;
    int64_t crc = -1;
    int64_t pad = -1;
    uint8_t version = kVersion2;
    std::string fill;
    for (int i = 0; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--out") outpath = argv[++i];
        else if (a == "--id") rec = parse_u64(argv[++i]);
        else if (a == "--seq") seq = parse_u64(argv[++i]);
        else if (a == "--len") len = parse_u64(argv[++i]);
        else if (a == "--seed") seed = parse_u64(argv[++i]);
        else if (a == "--crc") crc = static_cast<int64_t>(parse_u64(argv[++i]));
        else if (a == "--pad") pad = static_cast<int64_t>(parse_u64(argv[++i]));
        else if (a == "--version") version = static_cast<uint8_t>(parse_u64(argv[++i]));
        else if (a == "--fill") fill = argv[++i];
        else {
            std::fprintf(stderr, "gwgen frag: unknown option %s\n", a.c_str());
            return 2;
        }
    }
    if (rec == 0) {
        std::fprintf(stderr, "gwgen frag: --id required\n");
        return 2;
    }
    if (version != kVersion1 && version != kVersion2) {
        std::fprintf(stderr, "gwgen frag: --version must be 1 or 2\n");
        return 2;
    }
    std::vector<uint8_t> payload;
    if (!fill.empty()) {
        for (size_t i = 0; i + 1 < fill.size(); i += 2)
            payload.push_back(static_cast<uint8_t>(std::strtoul(fill.substr(i, 2).c_str(), nullptr, 16)));
    } else {
        payload = payload_for(seed, rec, seq, static_cast<uint32_t>(len));
    }
    if (!fill.empty() && payload.size() != len) {
        std::fprintf(stderr, "gwgen frag: --fill is %zu bytes, --len is %llu\n", payload.size(),
                     static_cast<unsigned long long>(len));
        return 2;
    }
    Out out;
    out.path = outpath;
    out.open();
    std::vector<uint8_t> b;
    uint32_t crcv = crc < 0 ? crc32_ieee(payload.data(), payload.size())
                            : static_cast<uint32_t>(crc);
    emit_header(b, kTypeFrag, rec, seq, static_cast<uint32_t>(payload.size()), crcv, version);
    b.insert(b.end(), payload.begin(), payload.end());
    size_t realpad = pad < 0 ? frame_pad(static_cast<uint32_t>(payload.size()))
                             : static_cast<size_t>(pad);
    b.insert(b.end(), realpad, 0);
    out.write_bytes(b);
    out.close();
    return 0;
}

// gwgen retr --out F --id REC --retr-id N --seq OFF --len L [--seed N]
//             [--fill HEXBYTES]
// Appends one chunk of a version-2 numbered retransmission.
int cmd_retr(int argc, char** argv) {
    std::string outpath = "-";
    uint64_t rec = 0, seq = 0, len = 0, seed = 1;
    uint64_t retr_id = 0;
    std::string fill;
    for (int i = 0; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--out") outpath = argv[++i];
        else if (a == "--id") rec = parse_u64(argv[++i]);
        else if (a == "--retr-id") retr_id = parse_u64(argv[++i]);
        else if (a == "--seq") seq = parse_u64(argv[++i]);
        else if (a == "--len") len = parse_u64(argv[++i]);
        else if (a == "--seed") seed = parse_u64(argv[++i]);
        else if (a == "--fill") fill = argv[++i];
        else {
            std::fprintf(stderr, "gwgen retr: unknown option %s\n", a.c_str());
            return 2;
        }
    }
    if (rec == 0 || retr_id == 0) {
        std::fprintf(stderr, "gwgen retr: --id and --retr-id are required\n");
        return 2;
    }
    if (retr_id > 0xFFFFFFFFull || len > kMaxFramePayload) {
        std::fprintf(stderr, "gwgen retr: retr-id or length out of range\n");
        return 2;
    }
    std::vector<uint8_t> payload;
    if (!fill.empty()) {
        for (size_t i = 0; i + 1 < fill.size(); i += 2)
            payload.push_back(static_cast<uint8_t>(std::strtoul(fill.substr(i, 2).c_str(), nullptr, 16)));
        if (payload.size() != len) {
            std::fprintf(stderr, "gwgen retr: --fill is %zu bytes, --len is %llu\n",
                         payload.size(), static_cast<unsigned long long>(len));
            return 2;
        }
    } else {
        payload = payload_for(seed, rec, seq, static_cast<uint32_t>(len));
    }
    Out out;
    out.path = outpath;
    out.open();
    emit_retr(out, rec, static_cast<uint32_t>(retr_id), seq, payload);
    out.close();
    return 0;
}

// gwgen retrend --out F --id REC --retr-id N [--abort] [--seq OFF]
// Appends the terminator of a version-2 numbered retransmission.
int cmd_retr_end(int argc, char** argv) {
    std::string outpath = "-";
    uint64_t rec = 0, retr_id = 0, seq = 0;
    bool abort_flag = false;
    for (int i = 0; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--out") outpath = argv[++i];
        else if (a == "--id") rec = parse_u64(argv[++i]);
        else if (a == "--retr-id") retr_id = parse_u64(argv[++i]);
        else if (a == "--seq") seq = parse_u64(argv[++i]);
        else if (a == "--abort") abort_flag = true;
        else {
            std::fprintf(stderr, "gwgen retrend: unknown option %s\n", a.c_str());
            return 2;
        }
    }
    if (rec == 0 || retr_id == 0) {
        std::fprintf(stderr, "gwgen retrend: --id and --retr-id are required\n");
        return 2;
    }
    if (retr_id > 0xFFFFFFFFull) {
        std::fprintf(stderr, "gwgen retrend: --retr-id out of range\n");
        return 2;
    }
    Out out;
    out.path = outpath;
    out.open();
    emit_retr_end(out, rec, static_cast<uint32_t>(retr_id),
                  abort_flag ? kRetrStatusAbort : kRetrStatusComplete, seq);
    out.close();
    return 0;
}

int cmd_end(int argc, char** argv) {
    std::string outpath = "-";
    uint64_t rec = 0, len = 0;
    uint64_t seed = 1;
    uint8_t version = kVersion2;
    std::string shahex;
    int64_t crc = -1;
    for (int i = 0; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--out") outpath = argv[++i];
        else if (a == "--id") rec = parse_u64(argv[++i]);
        else if (a == "--record") len = parse_u64(argv[++i]);
        else if (a == "--seed") seed = parse_u64(argv[++i]);
        else if (a == "--version") version = static_cast<uint8_t>(parse_u64(argv[++i]));
        else if (a == "--sha") shahex = argv[++i];
        else if (a == "--crc") crc = static_cast<int64_t>(parse_u64(argv[++i]));
        else {
            std::fprintf(stderr, "gwgen end: unknown option %s\n", a.c_str());
            return 2;
        }
    }
    if (rec == 0) {
        std::fprintf(stderr, "gwgen end: --id required\n");
        return 2;
    }
    if (version != kVersion1 && version != kVersion2) {
        std::fprintf(stderr, "gwgen end: --version must be 1 or 2\n");
        return 2;
    }
    uint32_t crcv;
    uint8_t sha[32];
    if (shahex.size() == 64) {
        for (int i = 0; i < 32; ++i)
            sha[i] = static_cast<uint8_t>(std::strtoul(shahex.substr(2 * i, 2).c_str(), nullptr, 16));
        crcv = crc >= 0 ? static_cast<uint32_t>(crc) : 0;
    } else {
        hash_record(seed, rec, len, &crcv, sha);
        if (crc >= 0) crcv = static_cast<uint32_t>(crc);
    }
    Out out;
    out.path = outpath;
    out.open();
    emit_end(out, rec, len, crcv, sha, version);
    out.close();
    return 0;
}

int cmd_abort(int argc, char** argv) {
    std::string outpath = "-";
    uint64_t rec = 0;
    uint8_t version = kVersion2;
    std::string text = "aborted";
    for (int i = 0; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--out") outpath = argv[++i];
        else if (a == "--id") rec = parse_u64(argv[++i]);
        else if (a == "--version") version = static_cast<uint8_t>(parse_u64(argv[++i]));
        else if (a == "--text") text = argv[++i];
        else {
            std::fprintf(stderr, "gwgen abort: unknown option %s\n", a.c_str());
            return 2;
        }
    }
    if (rec == 0) {
        std::fprintf(stderr, "gwgen abort: --id required\n");
        return 2;
    }
    if (version != kVersion1 && version != kVersion2) {
        std::fprintf(stderr, "gwgen abort: --version must be 1 or 2\n");
        return 2;
    }
    Out out;
    out.path = outpath;
    out.open();
    emit_abort(out, rec, text, version);
    out.close();
    return 0;
}

int cmd_dump(int argc, char** argv) {
    if (argc < 1) return 2;
    FILE* f = std::fopen(argv[0], "rb");
    if (!f) {
        std::perror(argv[0]);
        return 2;
    }
    std::vector<uint8_t> buf;
    int c;
    uint64_t offset = 0;
    while ((c = std::fgetc(f)) != EOF) buf.push_back(static_cast<uint8_t>(c));
    std::fclose(f);
    size_t i = 0;
    while (i + 40 <= buf.size()) {
        Header h;
        if (parse_fixed_header(buf.data() + i, &h) &&
            i + 40 + h.payload_len <= buf.size() &&
            crc32_ieee(buf.data() + i + 40, h.payload_len) == h.payload_crc) {
            const char* tname = h.type == kTypeFrag ? "frag"
                              : h.type == kTypeEnd ? "end"
                              : h.type == kTypeAbort ? "abort"
                              : h.type == kTypeRetr ? "retr" : "retrend";
            std::printf("{\"offset\":%llu,\"version\":%u,\"type\":\"%s\",\"record_id\":%llu,"
                        "\"seq\":%llu,\"payload_len\":%u,\"retr_id\":%u}\n",
                        static_cast<unsigned long long>(i),
                        static_cast<unsigned>(h.version), tname,
                        static_cast<unsigned long long>(h.record_id),
                        static_cast<unsigned long long>(h.seq), h.payload_len, h.retr_id);
            size_t next = i + 40 + h.payload_len + frame_pad(h.payload_len);
            i = next > i ? next : i + 1;
            offset = i;
        } else {
            ++i;
        }
    }
    (void)offset;
    return 0;
}

}  // namespace

// selftest: verifies that a fragment's payload is exactly the corresponding
// slice of the whole-record byte stream, that the END digest matches, and that
// generation is independent of where a slice starts (alignment included).
int cmd_selftest() {
    const uint64_t seed = 42;
    int failures = 0;
    for (uint64_t rec : {1ull, 7ull, 123456789ull}) {
        const uint64_t len = 5003;
        std::vector<uint8_t> whole = payload_for(seed, rec, 0, static_cast<uint32_t>(len));
        for (uint64_t off = 0; off < len; off += 137) {
            uint64_t n = std::min<uint64_t>(len - off, 316);
            std::vector<uint8_t> piece = payload_for(seed, rec, off, static_cast<uint32_t>(n));
            if (std::memcmp(piece.data(), whole.data() + off, n) != 0) {
                std::fprintf(stderr, "selftest: slice mismatch rec %llu off %llu\n",
                             static_cast<unsigned long long>(rec),
                             static_cast<unsigned long long>(off));
                ++failures;
            }
        }
        uint32_t crc;
        uint8_t sha[32];
        hash_record(seed, rec, len, &crc, sha);
        uint32_t crc2 = crc32_ieee(whole.data(), whole.size());
        uint8_t sha2[32];
        Sha256 s2;
        s2.update(whole.data(), whole.size());
        s2.final(sha2);
        if (crc != crc2 || std::memcmp(sha, sha2, 32) != 0) {
            std::fprintf(stderr, "selftest: digest mismatch rec %llu\n",
                         static_cast<unsigned long long>(rec));
            ++failures;
        }
    }
    if (failures == 0) std::printf("gwgen selftest OK\n");
    return failures == 0 ? 0 : 1;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr,
                     "usage: gwgen make|frag|retr|retrend|end|abort|dump|selftest ... "
                     "(see source header)\n");
        return 2;
    }
    std::string cmd = argv[1];
    if (cmd == "make") return cmd_make(argc - 2, argv + 2);
    if (cmd == "frag") return cmd_frag(argc - 2, argv + 2);
    if (cmd == "retr") return cmd_retr(argc - 2, argv + 2);
    if (cmd == "retrend") return cmd_retr_end(argc - 2, argv + 2);
    if (cmd == "end") return cmd_end(argc - 2, argv + 2);
    if (cmd == "abort") return cmd_abort(argc - 2, argv + 2);
    if (cmd == "dump") return cmd_dump(argc - 2, argv + 2);
    if (cmd == "selftest") return cmd_selftest();
    std::fprintf(stderr, "gwgen: unknown command %s\n", cmd.c_str());
    return 2;
}
