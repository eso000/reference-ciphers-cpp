#include <algorithm>
#include <array>
#include <bit>
#include <vector>
#include <string>
#include <stdexcept>

#include "block/Serpent.h"
#include <iterator>
#include "Serpent_data.h"
#include "bits.h"
#include "force_inline.h"

namespace block {

using namespace detail;
using namespace tables::serpent;

/* The block is held as four 32-bit words in little-endian bit order, so the
   paper's "<<<" and "<<" (Serpent proposal, Section 3) are plain rotl and
   masked left shifts on those words. */

/* The ten steps of the paper's linear transformation, in its order. */
FORCE_INLINE void serpent_LT(std::span<uint32_t, 4> x) {
    x[0] = std::rotl(x[0], 13);
    x[2] = std::rotl(x[2], 3);
    x[1] = x[1] ^ x[0] ^ x[2];
    x[3] = x[3] ^ x[2] ^ (x[0] << 3);
    x[1] = std::rotl(x[1], 1);
    x[3] = std::rotl(x[3], 7);
    x[0] = x[0] ^ x[1] ^ x[3];
    x[2] = x[2] ^ x[3] ^ (x[1] << 7);
    x[0] = std::rotl(x[0], 5);
    x[2] = std::rotl(x[2], 22);
}

/* The same ten steps in reverse order, with every rotation turned around. */
FORCE_INLINE void serpent_invLT(std::span<uint32_t, 4> x) {
    x[2] = std::rotr(x[2], 22);
    x[0] = std::rotr(x[0], 5);
    x[2] = x[2] ^ x[3] ^ (x[1] << 7);
    x[0] = x[0] ^ x[1] ^ x[3];
    x[3] = std::rotr(x[3], 7);
    x[1] = std::rotr(x[1], 1);
    x[3] = x[3] ^ x[2] ^ (x[0] << 3);
    x[1] = x[1] ^ x[0] ^ x[2];
    x[2] = std::rotr(x[2], 3);
    x[0] = std::rotr(x[0], 13);
}

FORCE_INLINE void serpent_addRoundKey(std::span<uint32_t, 4> x, int i, const Serpent &s) {
    x[0] ^= s.Subkeys[(i << 2)];
    x[1] ^= s.Subkeys[(i << 2) + 1];
    x[2] ^= s.Subkeys[(i << 2) + 2];
    x[3] ^= s.Subkeys[(i << 2) + 3];
}

/* Rounds 0 to 30: key mixing, S-box i mod 8, linear transformation. */
FORCE_INLINE void serpent_round(std::span<uint32_t, 4> x, int i, const Serpent &s) {
    serpent_addRoundKey(x, i, s);
    s.applySBox(x, i % 8);
    serpent_LT(x);
}

/* The inverse round: the same steps in reverse, with the S-box inverted. */
FORCE_INLINE void serpent_invRound(std::span<uint32_t, 4> x, int i, const Serpent &s) {
    serpent_invLT(x);
    s.applyInvSBox(x, i % 8);
    serpent_addRoundKey(x, i, s);
}

/* Word and byte conversion follow Serpent's bit order (Section 3.3): the first
   bit of the block is the least significant bit of word 0, so the four bytes of
   a word are read and written little-endian and left unreversed — exactly
   load32_le / store32_le. */

void Serpent::applySBox(std::span<uint32_t> x, int n) const {
    uint32_t r0 = x[0];
    uint32_t r1 = x[1];
    uint32_t r2 = x[2];
    uint32_t r3 = x[3];
    uint32_t r4 = 0;
    switch (n) {
    case 0:
        r3 ^= r0;
        r4 = r1;
        r1 &= r3;
        r4 ^= r2;
        r1 ^= r0;
        r0 |= r3;
        r0 ^= r4;
        r4 ^= r3;
        r3 ^= r2;
        r2 |= r1;
        r2 ^= r4;
        r4 ^= 0xffffffff;
        r4 |= r1;
        r1 ^= r3;
        r1 ^= r4;
        r3 |= r0;
        r1 ^= r3;
        r4 ^= r3;

        x[0] = r1;
        x[1] = r4;
        x[2] = r2;
        x[3] = r0;
        return;

    case 1:
        r0 ^= 0xffffffff;
        r2 ^= 0xffffffff;
        r4 = r0;
        r0 &= r1;
        r2 ^= r0;
        r0 |= r3;
        r3 ^= r2;
        r1 ^= r0;
        r0 ^= r4;
        r4 |= r1;
        r1 ^= r3;
        r2 |= r0;
        r2 &= r4;
        r0 ^= r1;
        r1 &= r2;
        r1 ^= r0;
        r0 &= r2;
        r0 ^= r4;

        x[0] = r2;
        x[1] = r0;
        x[2] = r3;
        x[3] = r1;
        return;

    case 2:
        r4 = r0;
        r0 &= r2;
        r0 ^= r3;
        r2 ^= r1;
        r2 ^= r0;
        r3 |= r4;
        r3 ^= r1;
        r4 ^= r2;
        r1 = r3;
        r3 |= r4;
        r3 ^= r0;
        r0 &= r1;
        r4 ^= r0;
        r1 ^= r3;
        r1 ^= r4;
        r4 ^= 0xffffffff;

        x[0] = r2;
        x[1] = r3;
        x[2] = r1;
        x[3] = r4;
        return;

    case 3:
        r4 = r0;
        r0 |= r3;
        r3 ^= r1;
        r1 &= r4;
        r4 ^= r2;
        r2 ^= r3;
        r3 &= r0;
        r4 |= r1;
        r3 ^= r4;
        r0 ^= r1;
        r4 &= r0;
        r1 ^= r3;
        r4 ^= r2;
        r1 |= r0;
        r1 ^= r2;
        r0 ^= r3;
        r2 = r1;
        r1 |= r3;
        r1 ^= r0;

        x[0] = r1;
        x[1] = r2;
        x[2] = r3;
        x[3] = r4;
        return;

    case 4:
        r1 ^= r3;
        r3 ^= 0xffffffff;
        r2 ^= r3;
        r3 ^= r0;
        r4 = r1;
        r1 &= r3;
        r1 ^= r2;
        r4 ^= r3;
        r0 ^= r4;
        r2 &= r4;
        r2 ^= r0;
        r0 &= r1;
        r3 ^= r0;
        r4 |= r1;
        r4 ^= r0;
        r0 |= r3;
        r0 ^= r2;
        r2 &= r3;
        r0 ^= 0xffffffff;
        r4 ^= r2;

        x[0] = r1;
        x[1] = r4;
        x[2] = r0;
        x[3] = r3;
        return;

    case 5:
        r0 ^= r1;
        r1 ^= r3;
        r3 ^= 0xffffffff;
        r4 = r1;
        r1 &= r0;
        r2 ^= r3;
        r1 ^= r2;
        r2 |= r4;
        r4 ^= r3;
        r3 &= r1;
        r3 ^= r0;
        r4 ^= r1;
        r4 ^= r2;
        r2 ^= r0;
        r0 &= r3;
        r2 ^= 0xffffffff;
        r0 ^= r4;
        r4 |= r3;
        r2 ^= r4;

        x[0] = r1;
        x[1] = r3;
        x[2] = r0;
        x[3] = r2;
        return;

    case 6:
        r2 ^= 0xffffffff;
        r4 = r3;
        r3 &= r0;
        r0 ^= r4;
        r3 ^= r2;
        r2 |= r4;
        r1 ^= r3;
        r2 ^= r0;
        r0 |= r1;
        r2 ^= r1;
        r4 ^= r0;
        r0 |= r3;
        r0 ^= r2;
        r4 ^= r3;
        r4 ^= r0;
        r3 ^= 0xffffffff;
        r2 &= r4;
        r2 ^= r3;

        x[0] = r0;
        x[1] = r1;
        x[2] = r4;
        x[3] = r2;
        return;

    case 7:
        r4 = r1;
        r1 |= r2;
        r1 ^= r3;
        r4 ^= r2;
        r2 ^= r1;
        r3 |= r4;
        r3 &= r0;
        r4 ^= r2;
        r3 ^= r1;
        r1 |= r4;
        r1 ^= r0;
        r0 |= r4;
        r0 ^= r2;
        r1 ^= r4;
        r2 ^= r1;
        r1 &= r0;
        r1 ^= r4;
        r2 ^= 0xffffffff;
        r2 |= r0;
        r4 ^= r2;

        x[0] = r4;
        x[1] = r3;
        x[2] = r1;
        x[3] = r0;
        return;
    }
}

void Serpent::applyInvSBox(std::span<uint32_t> x, int n) const {
    uint32_t nx0 = 0;
    uint32_t nx1 = 0;
    uint32_t nx2 = 0;
    uint32_t nx3 = 0;

    for (int bit = 0; bit < 32; ++bit) {
        uint8_t newbits = invSBox_data[n][(((x[0] >> bit) & 1) << 0 | ((x[1] >> bit) & 1) << 1 |
                                           ((x[2] >> bit) & 1) << 2 | ((x[3] >> bit) & 1) << 3)];
        nx0 |= ((newbits >> 0) & 1) << bit;
        nx1 |= ((newbits >> 1) & 1) << bit;
        nx2 |= ((newbits >> 2) & 1) << bit;
        nx3 |= ((newbits >> 3) & 1) << bit;
    }

    x[0] = nx0;
    x[1] = nx1;
    x[2] = nx2;
    x[3] = nx3;
}

void Serpent::generateKeys(std::span<const uint8_t> key) {
    keySet = false;
    /* Serpent's specification accepts any key of 1 to 256 bits and defines the
       padding for shorter ones, so a short key is legal rather than an error.
       Only the empty key and one longer than 32 bytes are refused. */
    if (key.empty() || key.size() > 32)
        throw std::invalid_argument("Serpent key must be 1 to 32 bytes, got " +
                                    std::to_string(key.size()));

    /* Section 3 padding: a key shorter than 256 bits gets a 1 bit appended,
       i.e. a 0x01 byte after the key bytes, then zero bytes up to 32. The
       words are little-endian, like the blocks. */
    std::array<uint8_t, 32> k{};
    std::copy(key.begin(), key.end(), k.begin());
    if (key.size() < 32)
        k[key.size()] = 0x01;

    uint32_t wi;
    std::array<uint32_t, 140> w{};

    for (size_t i = 0; i < 8; ++i)
        w[i] = load32_le(std::span<const uint8_t>{k}.subspan(4 * i, 4));

    /* Prekey recurrence (Section 4):
         w_i := (w_i-8 ^ w_i-5 ^ w_i-3 ^ w_i-1 ^ PHI ^ i) <<< 11
       with PHI the fractional part of the golden ratio, 0x9E3779B9. The eight
       key words are w_-8 .. w_-1, so w[8] holds w_0. */
    for (int i = 8; i < 140; ++i) {
        wi = w[i - 8] ^ w[i - 5] ^ w[i - 3] ^ w[i - 1] ^ 0x9E3779B9u ^ (uint32_t)(i - 8);
        wi = std::rotl(wi, 11);
        w[i] = wi;
    }
    /* Subkey i is prekeys 4i .. 4i+3 through S-box (3 - i) mod 8, which is the
       S3, S2, S1, S0, S7, S6, S5, S4 order listed in Section 4. C++'s % keeps
       the sign of the dividend, so the double modulo keeps the index in 0..7. */
    for (int i = 0; i < 33; ++i)
        applySBox(std::span<uint32_t>{w}.subspan(4 * i + 8, 4), ((3 - i) % 8 + 8) % 8);
    Subkeys.assign(w.begin() + 8, w.end());
    keySet = true;
}

void Serpent::encrypt_block(std::span<uint8_t, 16> block) const {
    std::array<uint32_t, 4> w{load32_le(block.subspan<0, 4>()), load32_le(block.subspan<4, 4>()),
                              load32_le(block.subspan<8, 4>()), load32_le(block.subspan<12, 4>())};

    for (int i = 0; i <= 30; ++i)
        serpent_round(w, i, *this);

    for (int j = 0; j < 4; ++j)
        w[j] ^= Subkeys[(31 << 2) + j];
    applySBox(w, 7); /* the last round used S7 */
    for (int j = 0; j < 4; ++j)
        w[j] ^= Subkeys[(32 << 2) + j];

    store32_le(block.subspan<0, 4>(), w[0]);
    store32_le(block.subspan<4, 4>(), w[1]);
    store32_le(block.subspan<8, 4>(), w[2]);
    store32_le(block.subspan<12, 4>(), w[3]);
}

void Serpent::decrypt_block(std::span<uint8_t, 16> block) const {
    std::array<uint32_t, 4> w{load32_le(block.subspan<0, 4>()), load32_le(block.subspan<4, 4>()),
                              load32_le(block.subspan<8, 4>()), load32_le(block.subspan<12, 4>())};

    for (int j = 0; j < 4; ++j)
        w[j] ^= Subkeys[(32 << 2) + j];
    applyInvSBox(w, 7); /* the last round used S7 */
    for (int j = 0; j < 4; ++j)
        w[j] ^= Subkeys[(31 << 2) + j];

    for (int i = 30; i >= 0; --i)
        serpent_invRound(w, i, *this);

    store32_le(block.subspan<0, 4>(), w[0]);
    store32_le(block.subspan<4, 4>(), w[1]);
    store32_le(block.subspan<8, 4>(), w[2]);
    store32_le(block.subspan<12, 4>(), w[3]);
}

size_t Serpent::blockSize() const noexcept { return 16; }

void Serpent::encryptBlock(std::span<uint8_t> block) const {
    requireBlock(block);
    encrypt_block(block.first<16>());
}

void Serpent::decryptBlock(std::span<uint8_t> block) const {
    requireBlock(block);
    decrypt_block(block.first<16>());
}

std::vector<uint8_t> Serpent::encrypt(std::span<const uint8_t> plt) const {
    return encryptMode(plt, BlockMode::ECB, Padding::PKCS7);
}

std::vector<uint8_t> Serpent::decrypt(std::span<const uint8_t> plt) const {
    return decryptMode(plt, BlockMode::ECB, Padding::PKCS7);
}

} // namespace block
