#pragma once

#include <cstdint>
#include <cstring>

#include "crc32.hpp"

namespace gw {

// ---------------------------------------------------------------------------
// Archive capture wire format (little-endian; frames padded to 8-byte bounds)
// ---------------------------------------------------------------------------
//
// Version 1, magic "GWR1":
//
//  off size field
//  0   4    magic       ASCII "GWR1"
//  4   1    version     1
//  5   1    type        1=FRAG, 2=END, 3=ABORT
//  6   1    flags       must be 0
//  7   1    header_len  must be 40
//  8   4    header_crc  CRC-32 (IEEE) of header bytes [12, header_len)
//  12  4    payload_len
//  16  8    record_id   1 .. 2^64-2
//  24  8    seq         byte offset of the payload inside the record
//  32  4    payload_crc CRC-32 of the payload bytes
//  36  4    reserved    must be 0
//  40  payload_len  payload
//      pad          zero bytes until the next multiple of 8
//
// Version 2, magic "GWR2": identical layout.  Types 1..3 keep their meaning;
// the reserved dword carries the retransmission id for the numbered
// retransmission frames:
//
//  4   1    version     2
//  36  4    retr_id     FRAG/END/ABORT: 0.  RETR/RETREND: 1 .. 2^32-1.
//
//  type 4 = RETR    one chunk of numbered retransmission `retr_id`.
//                   payload = record bytes starting at record offset `seq`,
//                   payload_crc over the chunk exactly as for FRAG.  Chunks
//                   of one retransmission are merged with FRAG semantics
//                   (overlapping bytes must be identical).
//  type 5 = RETREND 16-byte payload: u32 retr_id, u32 status, u64 seq.
//                   status 0 = retransmission complete; status 1 = aborted.
//                   An aborted retransmission fails ONLY its own record; the
//                   frame is self-delimiting so the reader never waits for a
//                   missing payload and never scans a payload for headers.
//
// FRAG : payload = record bytes starting at record offset `seq`.
//        Any order, any interleaving.  Overlaps must be byte-identical.
// END  : payload = u64 record_len, u32 record_crc32, 32-byte SHA-256.
//        `seq` must equal record_len.  END is the commit point; it carries no
//        record bytes.
// ABORT: payload = optional diagnostic text; the record is discarded.
//
// A reader never trusts a header it cannot verify: magic + version + type +
// flags + header_len + reserved/retr_id + header_crc make a header
// self-identifying.  After a damaged v1 frame the reader scans forward for
// the next valid header; a v2 reader instead advances by the damaged frame's
// declared length, so bytes inside a payload are never interpreted as frames.
// ---------------------------------------------------------------------------

enum : uint8_t {
    kMagic0 = 'G',
    kMagic1 = 'W',
    kMagic2R1 = 'R',
    kMagic3V1 = '1',
    kMagic3V2 = '2',
};
enum : uint8_t { kVersion1 = 1, kVersion2 = 2, kHeaderLen = 40 };
enum : uint8_t { kTypeFrag = 1, kTypeEnd = 2, kTypeAbort = 3,
                  kTypeRetr = 4, kTypeRetrEnd = 5 };
enum : uint32_t {
    kRetrStatusComplete = 0,
    kRetrStatusAbort = 1,
    kMaxFramePayload = 8u << 20,
};
enum : uint64_t { kMaxRecordLen = 1ull << 32 };  // format ceiling (record id, length)
enum : size_t { kEndPayloadLen = 44, kRetrEndPayloadLen = 16 };
enum : int { kFramePad = 8 };

struct Header {
    uint64_t record_id = 0;
    uint64_t seq = 0;
    uint32_t payload_len = 0;
    uint32_t payload_crc = 0;
    uint32_t retr_id = 0;
    uint8_t version = 0;
    uint8_t type = 0;
    uint8_t flags = 0;
    uint8_t header_len = 0;
};

inline uint32_t rd_u32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t rd_u64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

inline bool magic_v1_at(const uint8_t* p) {
    return p[0] == kMagic0 && p[1] == kMagic1 && p[2] == kMagic2R1 && p[3] == kMagic3V1;
}

inline bool magic_v2_at(const uint8_t* p) {
    return p[0] == kMagic0 && p[1] == kMagic1 && p[2] == kMagic2R1 && p[3] == kMagic3V2;
}

inline bool known_magic_at(const uint8_t* p) {
    return magic_v1_at(p) || magic_v2_at(p);
}

// Shared field validation for a header whose magic and header CRC already
// match.  Fills *h and returns true iff the header is fully trustworthy.
inline bool validate_header_fields(const uint8_t* p, Header* h) {
    h->version = p[4];
    h->type = p[5];
    h->flags = p[6];
    h->header_len = p[7];
    if (h->flags != 0 || h->header_len != kHeaderLen) return false;
    h->payload_len = rd_u32(p + 12);
    h->record_id = rd_u64(p + 16);
    h->seq = rd_u64(p + 24);
    h->payload_crc = rd_u32(p + 32);
    h->retr_id = rd_u32(p + 36);
    if (h->record_id == 0 || h->record_id >= 0xFFFFFFFFFFFFFFFEull) return false;
    if (h->payload_len > kMaxFramePayload) return false;
    if (h->seq > kMaxRecordLen) return false;
    if (h->version == kVersion1) {
        if (h->type < kTypeFrag || h->type > kTypeAbort) return false;
        if (h->retr_id != 0) return false;
        if (h->type == kTypeEnd && h->payload_len != kEndPayloadLen) return false;
    } else {  // kVersion2
        if (h->type < kTypeFrag || h->type > kTypeRetrEnd) return false;
        if (h->type == kTypeEnd && h->payload_len != kEndPayloadLen) return false;
        if (h->type == kTypeRetrEnd && h->payload_len != kRetrEndPayloadLen) return false;
        if ((h->type == kTypeRetr || h->type == kTypeRetrEnd) == (h->retr_id == 0))
            return false;  // retr frames carry an id; ordinary frames carry 0
    }
    return true;
}

// True iff the 40 header bytes form a frame header this reader can trust.
inline bool parse_fixed_header(const uint8_t* p, Header* h) {
    bool v1 = magic_v1_at(p);
    bool v2 = magic_v2_at(p);
    if (!v1 && !v2) return false;
    uint8_t want_version = v1 ? kVersion1 : kVersion2;
    if (p[4] != want_version) return false;
    if (p[7] != kHeaderLen) return false;
    uint32_t declared_crc = rd_u32(p + 8);
    if (declared_crc != crc32_ieee(p + 12, 28)) return false;
    return validate_header_fields(p, h);
}

inline size_t frame_pad(uint32_t payload_len) {
    return (kFramePad - (static_cast<size_t>(payload_len) & (kFramePad - 1))) & (kFramePad - 1);
}

}  // namespace gw
