/*
 * VitaZipRandom.cpp - zip_secure_random() replacement for PS Vita.
 *
 * libzip >= 1.12 keys its filename hash table (SipHash) from zip_secure_random() inside
 * _zip_hash_new(), i.e. on EVERY zip_open*(). If that returns false the open fails with
 * ZIP_ER_INTERNAL ("Internal error") before a single byte of the archive is read. The stock
 * implementation needs /dev/urandom (or an OpenSSL RNG with an entropy source), neither of which
 * exists on Vita, so with a current VitaSDK/vdpm libzip no .o2r can ever be opened.
 *
 * The key only hardens the hash table against attacker-chosen entry names; our archives are local,
 * so a time/address-seeded splitmix64 stream is plenty. Counter-based => thread safe.
 *
 * Defined twice on purpose (belt and braces):
 *   - zip_secure_random        : overrides the library's definition. Needs the link flag
 *                                --allow-multiple-definition, which Makefile.vita already passes.
 *   - __wrap_zip_secure_random : target of -Wl,--wrap=zip_secure_random (added to LIBS), which
 *                                redirects every call from the library's other objects here no
 *                                matter which definition the linker would have picked.
 */
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <sys/time.h>

namespace {

uint64_t MakeSeed() {
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 0;
    gettimeofday(&tv, nullptr);
    int local = 0;
    uint64_t s = (static_cast<uint64_t>(tv.tv_sec) << 32) ^ static_cast<uint64_t>(tv.tv_usec);
    s ^= static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&local)) * 0x9E3779B97F4A7C15ull;
    s ^= static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&MakeSeed)) << 17;
    return s ? s : 0x1234567887654321ull;
}

uint64_t NextWord() {
    static std::atomic<uint64_t> counter{ MakeSeed() };
    uint64_t z = counter.fetch_add(0x9E3779B97F4A7C15ull, std::memory_order_relaxed) + 0x9E3779B97F4A7C15ull;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

} // namespace

extern "C" bool zip_secure_random(uint8_t* buffer, uint16_t length) {
    uint16_t i = 0;
    while (i < length) {
        uint64_t w = NextWord();
        for (int b = 0; b < 8 && i < length; ++b, ++i) {
            buffer[i] = static_cast<uint8_t>(w >> (8 * b));
        }
    }
#ifdef VITA_ZIP_RANDOM_TRACE
    std::fprintf(stderr, "[VitaZipRandom] zip_secure_random(%u) served by project shim\n", (unsigned)length);
#endif
    return true;
}

extern "C" bool __wrap_zip_secure_random(uint8_t* buffer, uint16_t length) {
    return zip_secure_random(buffer, length);
}
