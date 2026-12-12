#pragma once

// First-arrival bookkeeping shared by the recovery reader (gwread) and the
// stream inspector (gwgen dump).
//
// A record is received as fragments that may overlap and retransmit.  Two
// facts have to be known for every record byte:
//
//   * whether it has been received at all (coverage), and
//   * where it *first* arrived in the capture volume, so a later fragment
//     that disagrees with it can point the operator at both suspicious bytes
//     in the original volume.
//
// Both are kept as a sorted, non-overlapping list of runs:
//
//   Arrival { start, end, base }
//
// meaning: record offsets [start, end) were first received from a frame whose
// payload byte for offset `start` sits at volume offset `base`.  Because a
// fragment's payload is contiguous both in the record and in the volume, the
// volume offset of any record offset o in the run is base + (o - start).
//
// The number of runs grows with the number of fragments (and overlap splits),
// not with the byte count of the record: the index is O(#fragments), which
// keeps the resident set bounded for large records assembled from many
// fragments.  Coverage is exactly the union of the runs, so no per-byte
// bitmap is needed at all.  Runs are merged as soon as they are adjacent in
// the record *and* adjacent in the volume, so replaying the same fragments in
// the same order in succession collapses back into one run and an
// out-of-order stream still needs only O(#fragments) runs.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace gw {

struct Arrival {
    uint64_t start;
    uint64_t end;
    uint64_t base;  // volume offset of the payload byte for record offset start
};

struct Conflict {
    uint64_t record_offset = 0;          // byte inside the record
    uint64_t first_volume_offset = 0;    // where that byte first arrived
    uint64_t current_volume_offset = 0;  // where this fragment carries it
};

inline std::string hex64(uint64_t v) {
    char s[24];
    std::snprintf(s, sizeof s, "0x%016llx", static_cast<unsigned long long>(v));
    return s;
}

// JSON fields describing a conflict, without the enclosing braces.  Shared by
// the recovery manifest (gwread) and the stream inspector (gwgen dump) so both
// name the same three positions:
//
//   record_offset         byte offset inside the record
//   first_volume_offset   absolute offset in the volume of the first arrival
//   current_volume_offset absolute offset in the volume of this arrival
//
// The alias keys carry the same values; consumers may use either spelling.
inline std::string conflict_fields(const Conflict& c) {
    std::string s;
    char b[768];
    std::snprintf(
        b, sizeof b,
        "\"record_offset\":%llu,\"record_offset_hex\":\"%s\","
        "\"conflict_offset\":%llu,"
        "\"first_volume_offset\":%llu,\"current_volume_offset\":%llu,"
        "\"first_arrival_volume_offset\":%llu,\"current_arrival_volume_offset\":%llu,"
        "\"conflict\":{\"record_offset\":%llu,\"record_offset_hex\":\"%s\","
        "\"first_volume_offset\":%llu,\"current_volume_offset\":%llu}",
        static_cast<unsigned long long>(c.record_offset), hex64(c.record_offset).c_str(),
        static_cast<unsigned long long>(c.record_offset),
        static_cast<unsigned long long>(c.first_volume_offset),
        static_cast<unsigned long long>(c.current_volume_offset),
        static_cast<unsigned long long>(c.first_volume_offset),
        static_cast<unsigned long long>(c.current_volume_offset),
        static_cast<unsigned long long>(c.record_offset), hex64(c.record_offset).c_str(),
        static_cast<unsigned long long>(c.first_volume_offset),
        static_cast<unsigned long long>(c.current_volume_offset));
    s = b;
    return s;
}

// Access to bytes stored by earlier fragments, for conflict comparison.
// `iv` is the run the offsets fall in; `off` is the first record offset and
// [off, off+n) must lie inside [iv.start, iv.end).
class StoredBytes {
public:
    virtual ~StoredBytes() = default;
    virtual bool read(const Arrival& iv, uint64_t off, uint8_t* dst, size_t n) = 0;
};

enum class MergeResult { kOk, kConflict, kIoError };

// Bytes fetched from the stored record per comparison read.  The buffer is
// allocated only when a fragment actually overlaps already-covered bytes.
constexpr size_t kCompareChunk = 256 * 1024;

class FirstArrival {
public:
    // Merge payload [seq, seq+len) into the index.  Bytes already covered are
    // compared against the stored content; the earliest mismatch (smallest
    // record offset) yields kConflict and is described in *c.  On kConflict
    // the index is left untouched.
    //
    // volume_payload_off is the volume offset of payload[0], i.e. the first
    // content byte of the fragment frame on the original volume.
    MergeResult merge(uint64_t seq, uint64_t len, uint64_t volume_payload_off,
                      const uint8_t* payload, StoredBytes& stored, Conflict* c) {
        const uint64_t end = seq + len;
        if (len == 0) return MergeResult::kOk;

        // First run whose end is past `seq`.  Runs are disjoint and sorted.
        auto it = iv_.upper_bound(seq);
        if (it != iv_.begin()) {
            auto prev = std::prev(it);
            if (prev->second.end > seq) it = prev;
        }

        // Compare every already-covered byte the new payload overlaps.  All
        // mismatches are examined and the smallest record offset is reported,
        // so the fragment that first disagrees is described by the earliest
        // disagreeing byte it carries.
        std::vector<uint8_t> buf;
        bool found = false;
        for (auto jt = it; jt != iv_.end() && jt->second.start < end; ++jt) {
            const Arrival& a = jt->second;
            uint64_t lo = std::max(a.start, seq);
            uint64_t hi = std::min(a.end, end);
            if (lo >= hi) continue;
            if (buf.empty()) buf.resize(kCompareChunk);
            uint64_t o = lo;
            while (o < hi) {
                size_t n = static_cast<size_t>(std::min<uint64_t>(hi - o, buf.size()));
                if (!stored.read(a, o, buf.data(), n)) return MergeResult::kIoError;
                const uint8_t* want = payload + (o - seq);
                for (size_t b = 0; b < n; ++b) {
                    if (buf[b] != want[b]) {
                        uint64_t off = o + b;
                        if (c && (!found || off < c->record_offset)) {
                            c->record_offset = off;
                            c->first_volume_offset = a.base + (off - a.start);
                            c->current_volume_offset = volume_payload_off + (off - seq);
                        }
                        found = true;
                        // No earlier offset can exist in this or a later run.
                        o = hi;
                        break;
                    }
                }
                if (found) break;
                o += n;
            }
            if (found) break;
        }
        if (found) return MergeResult::kConflict;

        // Record the not-yet-covered runs, with this fragment's volume
        // position as their first-arrival provenance.
        uint64_t pos = seq;
        auto jt = it;
        for (; jt != iv_.end() && jt->second.start < end; ++jt) {
            const Arrival& a = jt->second;
            if (a.start > pos) {
                uint64_t g1 = std::min(a.start, end);
                if (g1 > pos) insert({pos, g1, volume_payload_off + (pos - seq)});
            }
            if (a.end > pos) pos = a.end;
            if (pos >= end) break;
        }
        if (pos < end) insert({pos, end, volume_payload_off + (pos - seq)});

        if (end > max_end_) max_end_ = end;
        return MergeResult::kOk;
    }

    // True iff runs cover exactly [0, len).
    bool complete(uint64_t len) const {
        if (len == 0) return true;
        uint64_t cov = 0;
        for (const auto& kv : iv_) {
            const Arrival& a = kv.second;
            if (a.start > cov) return false;
            if (a.end > cov) {
                cov = a.end;
                if (cov >= len) return true;
            }
        }
        return cov >= len;
    }

    uint64_t max_end() const { return max_end_; }
    size_t runs() const { return iv_.size(); }

private:
    static bool contiguous(const Arrival& a, const Arrival& b) {
        return a.end == b.start && a.base + (b.start - a.start) == b.base;
    }

    // Insert a run that does not overlap any existing run.
    void insert(Arrival g) {
        auto it = iv_.lower_bound(g.start);
        if (it != iv_.begin()) {
            auto prv = std::prev(it);
            if (contiguous(prv->second, g)) {
                prv->second.end = g.end;
                // The gap may also have bridged into the next run.
                if (it != iv_.end() && it->first == prv->second.end &&
                    contiguous(prv->second, it->second)) {
                    prv->second.end = it->second.end;
                    iv_.erase(it);
                }
                return;
            }
        }
        if (it != iv_.end() && it->first == g.end && contiguous(g, it->second)) {
            g.end = it->second.end;
            iv_.erase(it);
        }
        iv_.emplace(g.start, g);
    }

    std::map<uint64_t, Arrival> iv_;  // keyed by start, disjoint, ordered
    uint64_t max_end_ = 0;
};

}  // namespace gw
