#pragma once

#include <cstddef>
#include <cstdint>

namespace gw {

// CRC-32/ISO-HDLC (the "zlib" CRC-32).  This exact algorithm is used for both
// the frame-header checksum and the fragment-payload checksum.
namespace detail {
struct Crc32Table {
    uint32_t v[256];
    Crc32Table() {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            v[i] = c;
        }
    }
};
inline const Crc32Table& crc32_table() {
    static const Crc32Table t;
    return t;
}
}  // namespace detail

// Streaming CRC-32 so records larger than memory can be verified.
class Crc32Stream {
public:
    Crc32Stream() : state_(0xFFFFFFFFu) {}
    void update(const void* data, size_t len) {
        const uint32_t* t = detail::crc32_table().v;
        const uint8_t* p = static_cast<const uint8_t*>(data);
        uint32_t c = state_;
        for (size_t i = 0; i < len; ++i) c = t[(c ^ p[i]) & 0xFFu] ^ (c >> 8);
        state_ = c;
    }
    uint32_t final() const { return state_ ^ 0xFFFFFFFFu; }
    void reset() { state_ = 0xFFFFFFFFu; }

private:
    uint32_t state_;
};

inline uint32_t crc32_ieee(const void* data, size_t len) {
    Crc32Stream s;
    s.update(data, len);
    return s.final();
}

}  // namespace gw
