// Example consumer of a gwread result directory, for a local analysis program.
// Build: g++ -std=c++17 -O2 -Wno-deprecated-declarations \
//            -o read_results examples/read_results.cpp -lcrypto
//
// Reads manifest.jsonl from a result directory (written by gwread) and opens
// every delivered record, verifying its length and SHA-256 as it goes.  A
// real analysis program would hand the record bytes to its own parser
// instead, e.g. by streaming them from the file.
//
//   ./read_results RESULTS_DIR
//
// Exit status 0 means every "ok" record was verified; failed records are
// printed by id and reason (they have no content).

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include <sys/stat.h>

#include <openssl/evp.h>

namespace {

// Minimal extraction of a top-level string/number field from one JSON line.
// The manifest is written by gwread with a fixed shape, so this is sufficient;
// error out rather than guess if a field is missing.
bool field_str(const std::string& line, const std::string& key, std::string* out) {
    std::string pat = "\"" + key + "\":\"";
    size_t at = line.find(pat);
    if (at == std::string::npos) return false;
    at += pat.size();
    size_t end = line.find('"', at);
    if (end == std::string::npos) return false;
    *out = line.substr(at, end - at);
    return true;
}

bool field_u64(const std::string& line, const std::string& key, uint64_t* out) {
    std::string pat = "\"" + key + "\":";
    size_t at = line.find(pat);
    if (at == std::string::npos) return false;
    at += pat.size();
    size_t end = at;
    while (end < line.size() && line[end] >= '0' && line[end] <= '9') ++end;
    if (end == at) return false;
    *out = std::strtoull(line.substr(at, end - at).c_str(), nullptr, 10);
    return true;
}

std::string sha256_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::string();
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    std::vector<char> buf(1 << 20);
    while (in) {
        in.read(buf.data(), buf.size());
        std::streamsize n = in.gcount();
        if (n > 0) EVP_DigestUpdate(ctx, buf.data(), static_cast<size_t>(n));
    }
    unsigned char digest[32];
    EVP_DigestFinal_ex(ctx, digest, nullptr);
    EVP_MD_CTX_free(ctx);
    std::string hex(64, '0');
    for (int i = 0; i < 32; ++i) {
        unsigned v = digest[i];
        hex[static_cast<size_t>(2 * i)] = "0123456789abcdef"[v >> 4];
        hex[static_cast<size_t>(2 * i + 1)] = "0123456789abcdef"[v & 15];
    }
    return hex;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s RESULTS_DIR\n", argv[0]);
        return 2;
    }
    std::string dir = argv[1];
    std::ifstream manifest(dir + "/manifest.jsonl");
    if (!manifest) {
        std::fprintf(stderr, "cannot open %s/manifest.jsonl\n", dir.c_str());
        return 2;
    }
    std::string line;
    int ok = 0, failed = 0, bad = 0;
    while (std::getline(manifest, line)) {
        if (line.find("\"event\":\"record\"") == std::string::npos) continue;
        uint64_t id = 0, bytes = 0;
        field_u64(line, "record_id", &id);
        if (line.find("\"status\":\"ok\"") != std::string::npos) {
            std::string file, want_sha;
            if (!field_str(line, "file", &file) || !field_u64(line, "bytes", &bytes) ||
                !field_str(line, "sha256", &want_sha)) {
                std::fprintf(stderr, "malformed manifest line for record %llu\n",
                             static_cast<unsigned long long>(id));
                ++bad;
                continue;
            }
            std::string path = dir + "/" + file;
            struct stat st;
            if (stat(path.c_str(), &st) != 0 ||
                static_cast<uint64_t>(st.st_size) != bytes) {
                std::fprintf(stderr, "record %llu: size mismatch\n",
                             static_cast<unsigned long long>(id));
                ++bad;
                continue;
            }
            if (sha256_file(path) != want_sha) {
                std::fprintf(stderr, "record %llu: digest mismatch\n",
                             static_cast<unsigned long long>(id));
                ++bad;
                continue;
            }
            // This is where an analysis program would consume the file:
            // std::ifstream record(path, std::ios::binary) ...
            ++ok;
        } else {
            std::string reason;
            field_str(line, "reason", &reason);
            std::printf("record %llu failed: %s\n",
                        static_cast<unsigned long long>(id), reason.c_str());
            ++failed;
        }
    }
    std::printf("%d delivered verified, %d failed, %d problems\n", ok, failed, bad);
    return bad == 0 ? 0 : 1;
}
