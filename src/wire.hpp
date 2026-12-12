#pragma once

#include <cstdint>
#include <cstring>

#include "crc32.hpp"

namespace gw {

// ---------------------------------------------------------------------------
// Archive capture wire format (little-endian; frames padded to 8-byte bounds)
// ---------------------------------------------------------------------------
//
//  off size field
//  0   4    magic       ASCII "GWR1"  (0x31525747 little-endian)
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
// FRAG : payload = record bytes starting at record offset `seq`.
//        Any order, any interleaving.  Overlaps must be byte-identical.
// END  : payload = u64 record_len, u32 record_crc32, 32-byte SHA-256.
//        `seq` must equal record_len.  END is the commit point; it carries no
//        record bytes.
// ABORT: payload = optional diagnostic text; the record is discarded.
//
// A reader never trusts a header it cannot verify: magic + version + type +
// flags + header_len + reserved + header_crc make a header self-identifying.
// After any damaged frame the reader scans forward for the next valid header,
// so the only frames lost are the damaged ones.
// ---------------------------------------------------------------------------

enum : uint8_t { kMagic0 = 'G', kMagic1 = 'W', kMagic2 = 'R', kMagic3 = '1' };
enum : uint8_t { kVersion = 1, kHeaderLen = 40 };
enum : uint8_t { kVersion2 = 2, kHeaderLen2 = 48 };
enum : uint8_t { kTypeFrag = 1, kTypeEnd = 2, kTypeAbort = 3 };
enum : uint32_t { kMaxFramePayload = 8u << 20 };
enum : uint64_t { kMaxRecordLen = 1ull << 32 };  // format ceiling (record id, length)
enum : size_t { kEndPayloadLen = 44 };
enum : int { kFramePad = 8 };

struct Header {
    uint64_t record_id = 0;
    uint64_t seq = 0;
    uint64_t stream_off = 0;  // v2 only: absolute byte offset of the frame
    uint32_t payload_len = 0;
    uint32_t payload_crc = 0;
    uint8_t type = 0;
    uint8_t flags = 0;
    uint8_t header_len = 0;
    uint8_t version = 0;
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

inline bool magic_at(const uint8_t* p) {
    return p[0] == kMagic0 && p[1] == kMagic1 && p[2] == kMagic2 && p[3] == kMagic3;
}

// True iff the 40 header bytes form a version-1 frame header this reader can
// trust.
inline bool parse_fixed_header(const uint8_t* p, Header* h) {
    if (!magic_at(p)) return false;
    if (p[4] != kVersion || p[6] != 0 || p[7] != kHeaderLen) return false;
    h->version = kVersion;
    h->type = p[5];
    h->flags = p[6];
    h->header_len = p[7];
    uint32_t declared_crc = rd_u32(p + 8);
    if (declared_crc != crc32_ieee(p + 12, 28)) return false;
    h->payload_len = rd_u32(p + 12);
    h->record_id = rd_u64(p + 16);
    h->seq = rd_u64(p + 24);
    h->payload_crc = rd_u32(p + 32);
    if (rd_u32(p + 36) != 0) return false;
    if (h->type < kTypeFrag || h->type > kTypeAbort) return false;
    if (h->record_id == 0 || h->record_id >= 0xFFFFFFFFFFFFFFFEull) return false;
    if (h->payload_len > kMaxFramePayload) return false;
    if (h->seq > kMaxRecordLen) return false;
    if (h->type == kTypeEnd && h->payload_len != kEndPayloadLen) return false;
    return true;
}

// Version 2 header (48 bytes).  Same layout as v1 plus a u64 stream offset at
// [40,48): the absolute byte position of this frame in the capture stream.
// The header CRC covers bytes [12,48).  The stream offset makes every frame
// boundary provably genuine: a header embedded inside another frame's payload
// carries the wrong offset and is rejected during resynchronisation.
//
//  off size field
//  0   4    magic       ASCII "GWR1"
//  4   1    version     2
//  5   1    type        1=FRAG, 2=END, 3=ABORT
//  6   1    flags       must be 0
//  7   1    header_len  must be 48
//  8   4    header_crc  CRC-32 of header bytes [12, 48)
//  12  4    payload_len
//  16  8    record_id   1 .. 2^64-2
//  24  8    seq         record offset (FRAG) or record length (END)
//  32  4    payload_crc CRC-32 of the payload bytes
//  36  4    reserved    must be 0
//  40  8    stream_off  absolute offset of this frame in the stream
//  48  payload_len  payload
//      pad          zero bytes until the next multiple of 8
inline bool parse_v2_header(const uint8_t* p, Header* h) {
    if (!magic_at(p)) return false;
    if (p[4] != kVersion2 || p[6] != 0 || p[7] != kHeaderLen2) return false;
    h->version = kVersion2;
    h->type = p[5];
    h->flags = p[6];
    h->header_len = p[7];
    uint32_t declared_crc = rd_u32(p + 8);
    if (declared_crc != crc32_ieee(p + 12, 36)) return false;
    h->payload_len = rd_u32(p + 12);
    h->record_id = rd_u64(p + 16);
    h->seq = rd_u64(p + 24);
    h->payload_crc = rd_u32(p + 32);
    if (rd_u32(p + 36) != 0) return false;
    h->stream_off = rd_u64(p + 40);
    if (h->type < kTypeFrag || h->type > kTypeAbort) return false;
    if (h->record_id == 0 || h->record_id >= 0xFFFFFFFFFFFFFFFEull) return false;
    if (h->payload_len > kMaxFramePayload) return false;
    if (h->seq > kMaxRecordLen) return false;
    if (h->type == kTypeEnd && h->payload_len != kEndPayloadLen) return false;
    return true;
}

// Narrow pre-validation used while scanning damaged bytes: cheap checks that
// decide whether a full header parse at this position is worth doing.  Works
// for both header sizes (the caller supplies the expected header length).
inline bool header_probe(const uint8_t* p, uint8_t version, uint8_t header_len) {
    if (!magic_at(p)) return false;
    if (p[4] != version || p[6] != 0 || p[7] != header_len) return false;
    uint8_t type = p[5];
    if (type < kTypeFrag || type > kTypeAbort) return false;
    return true;
}

inline size_t frame_pad(uint32_t payload_len) {
    return (kFramePad - (static_cast<size_t>(payload_len) & (kFramePad - 1))) & (kFramePad - 1);
}

}  // namespace gw
