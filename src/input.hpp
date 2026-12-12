#pragma once

// Sequential byte source with a bounded look-ahead window, shared by the
// recovery reader (gwread) and the stream inspector (gwgen dump).
//
// The window is large enough for one maximum-sized frame, so a frame is never
// split across a refill and damaged-stream resynchronisation stays a pure
// memory scan.  The source only issues read(2): it never seeks, so the same
// code works for a file and for stdin (a pipe).

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <unistd.h>

#include "wire.hpp"

namespace gw {

constexpr size_t kInputCap = kMaxFramePayload + 64 * 1024;  // 8 MiB + 64 KiB

class ByteSource {
public:
    explicit ByteSource(int fd, size_t cap = kInputCap) : fd_(fd), cap_(cap) {
        buf_ = static_cast<uint8_t*>(std::malloc(cap_));
        if (!buf_) {
            std::fprintf(stderr, "out of memory for input window\n");
            std::exit(2);
        }
    }
    ~ByteSource() { std::free(buf_); }

    ByteSource(const ByteSource&) = delete;
    ByteSource& operator=(const ByteSource&) = delete;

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
    // Absolute byte offset of the current position on the input volume.
    uint64_t pos() const { return pos_; }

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

}  // namespace gw
