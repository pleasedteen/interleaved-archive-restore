#pragma once

// Shared bounded sequential byte source for the GWR1 tools.
//
// Input is consumed strictly forward (read(2) only, no seeking).  The source
// keeps a small look-ahead window: frames that fit are handled from the
// window, while larger payloads are streamed through a caller-provided buffer
// with read_exact()/skip_exact().  Resident memory is therefore a function of
// the window size only, never of the frame or record size.

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <unistd.h>

namespace gw {

// Window used by both tools when scanning a capture stream.
enum : size_t { kInputWindow = 64 * 1024 };

class ByteSource {
public:
    ByteSource(int fd, size_t cap) : fd_(fd), cap_(cap) {
        buf_ = static_cast<uint8_t*>(std::malloc(cap_));
        if (!buf_) {
            std::fprintf(stderr, "gwread: out of memory for input window\n");
            std::exit(2);
        }
    }
    ~ByteSource() { std::free(buf_); }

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

    // Read exactly `len` bytes into `dst`, without growing the window.  Used
    // for payloads too large to hold whole.  Returns false at end-of-input
    // (short_ true) or on a read error (err() true).
    bool read_exact(uint8_t* dst, size_t len, bool* short_) {
        *short_ = false;
        size_t off = static_cast<size_t>(pos_ - base_);
        if (off >= n_) {
            base_ = pos_;
            n_ = 0;
            off = 0;
        }
        size_t have = n_ - off;
        if (have > 0) {
            size_t take = std::min(have, len);
            std::memcpy(dst, buf_ + off, take);
            if (take < have) {
                std::memmove(buf_, buf_ + off + take, have - take);
                n_ = have - take;
            } else {
                n_ = 0;
            }
            base_ = pos_ + take;
            pos_ += take;
            dst += take;
            len -= take;
        }
        while (len > 0) {
            ssize_t r = ::read(fd_, dst, len);
            if (r < 0) {
                if (errno == EINTR) continue;
                err_ = true;
                return false;
            }
            if (r == 0) {
                eof_ = true;
                *short_ = true;
                return false;
            }
            bytes_ += static_cast<uint64_t>(r);
            dst += r;
            len -= static_cast<size_t>(r);
            pos_ += static_cast<uint64_t>(r);
        }
        if (n_ == 0) base_ = pos_;
        return true;
    }

    // Discard exactly `len` bytes from the current position.
    bool skip_exact(uint8_t* scratch, size_t scratch_len, size_t len, bool* short_) {
        *short_ = false;
        while (len > 0) {
            size_t take = std::min(len, scratch_len);
            if (!read_exact(scratch, take, short_)) return false;
            len -= take;
        }
        return true;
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

}  // namespace gw
