#include <array>
#include <vector>
#include <string>
#include <stdexcept>

#include "block/Blowfish.h"
#include <iterator>
#include "Blowfish_data.h"
#include "bits.h"
#include "force_inline.h"

namespace block {

using namespace detail;
using namespace tables::blowfish;

FORCE_INLINE uint32_t blowfish_F(const Blowfish &bf, uint32_t x) {
    return ((bf.SBoxes0[byte0(x)] + bf.SBoxes1[byte1(x)]) ^ bf.SBoxes2[byte2(x)]) +
           bf.SBoxes3[byte3(x)];
}

FORCE_INLINE void blowfish_round(uint32_t &l, uint32_t &r, int i, const Blowfish &bf) {
    l ^= bf.Subkeys[i];
    r ^= blowfish_F(bf, l);
}

static void blowfishEncryptRaw(const Blowfish &bf, std::span<uint8_t, 8> block) {
    uint32_t left = load32_be(block.first<4>());
    uint32_t right = load32_be(block.subspan<4, 4>());

    blowfish_round(left, right, 0, bf);
    blowfish_round(right, left, 1, bf);
    blowfish_round(left, right, 2, bf);
    blowfish_round(right, left, 3, bf);
    blowfish_round(left, right, 4, bf);
    blowfish_round(right, left, 5, bf);
    blowfish_round(left, right, 6, bf);
    blowfish_round(right, left, 7, bf);
    blowfish_round(left, right, 8, bf);
    blowfish_round(right, left, 9, bf);
    blowfish_round(left, right, 10, bf);
    blowfish_round(right, left, 11, bf);
    blowfish_round(left, right, 12, bf);
    blowfish_round(right, left, 13, bf);
    blowfish_round(left, right, 14, bf);
    blowfish_round(right, left, 15, bf);
    left ^= bf.Subkeys[16];
    right ^= bf.Subkeys[17];

    store32_be(block.subspan<4, 4>(), left);
    store32_be(block.first<4>(), right);
}

void Blowfish::encryptBlock(std::span<uint8_t> block) const {
    requireBlock(block);
    blowfishEncryptRaw(*this, block.first<8>());
}

void Blowfish::decryptBlock(std::span<uint8_t> block) const {
    requireBlock(block);
    uint32_t left = load32_be(block.first<4>());
    uint32_t right = load32_be(block.subspan<4, 4>());

    blowfish_round(left, right, 17, *this);
    blowfish_round(right, left, 16, *this);
    blowfish_round(left, right, 15, *this);
    blowfish_round(right, left, 14, *this);
    blowfish_round(left, right, 13, *this);
    blowfish_round(right, left, 12, *this);
    blowfish_round(left, right, 11, *this);
    blowfish_round(right, left, 10, *this);
    blowfish_round(left, right, 9, *this);
    blowfish_round(right, left, 8, *this);
    blowfish_round(left, right, 7, *this);
    blowfish_round(right, left, 6, *this);
    blowfish_round(left, right, 5, *this);
    blowfish_round(right, left, 4, *this);
    blowfish_round(left, right, 3, *this);
    blowfish_round(right, left, 2, *this);
    left ^= Subkeys[1];
    right ^= Subkeys[0];

    store32_be(block.subspan<4, 4>(), left);
    store32_be(block.first<4>(), right);
}

void Blowfish::generateKeys(std::span<const uint8_t> key) {
    keySet = false;
    /* Blowfish keys are 4 to 56 bytes (32 to 448 bits). The lower bound is
       part of the specification, so shorter keys are rejected here even
       though Schneier's set_key page also lists 1- to 3-byte examples;
       the C and Python siblings enforce the same range. The upper bound
       is the cipher's 448-bit maximum. */
    if (key.size() < 4 || key.size() > 56)
        throw std::invalid_argument("Blowfish key must be 4 to 56 bytes, got " +
                                    std::to_string(key.size()));
    Subkeys.clear();
    for (int i = 0; i < 18; ++i) {
        size_t o = (size_t)(4 * i) % key.size();
        uint32_t w = ((uint32_t)key[o] << 24) | ((uint32_t)key[(o + 1) % key.size()] << 16) |
                     ((uint32_t)key[(o + 2) % key.size()] << 8) |
                     (uint32_t)key[(o + 3) % key.size()];
        Subkeys.push_back(PBox_data[i] ^ w);
    }

    SBoxes0 = SBox_data[0];
    SBoxes1 = SBox_data[1];
    SBoxes2 = SBox_data[2];
    SBoxes3 = SBox_data[3];

    std::array<uint8_t, 8> P{};

    for (int i = 0; i < (int)Subkeys.size(); i = i + 2) {
        blowfishEncryptRaw(*this, P);
        Subkeys[i] = ((uint32_t)P[0] << 24) + ((uint32_t)P[1] << 16) + ((uint32_t)P[2] << 8) + P[3];
        Subkeys[i + 1] =
            ((uint32_t)P[4] << 24) + ((uint32_t)P[5] << 16) + ((uint32_t)P[6] << 8) + P[7];
    }
    for (int i = 0; i < (int)SBoxes0.size(); i = i + 2) {
        blowfishEncryptRaw(*this, P);
        SBoxes0[i] = ((uint32_t)P[0] << 24) + ((uint32_t)P[1] << 16) + ((uint32_t)P[2] << 8) + P[3];
        SBoxes0[i + 1] =
            ((uint32_t)P[4] << 24) + ((uint32_t)P[5] << 16) + ((uint32_t)P[6] << 8) + P[7];
    }
    for (int i = 0; i < (int)SBoxes1.size(); i = i + 2) {
        blowfishEncryptRaw(*this, P);
        SBoxes1[i] = ((uint32_t)P[0] << 24) + ((uint32_t)P[1] << 16) + ((uint32_t)P[2] << 8) + P[3];
        SBoxes1[i + 1] =
            ((uint32_t)P[4] << 24) + ((uint32_t)P[5] << 16) + ((uint32_t)P[6] << 8) + P[7];
    }
    for (int i = 0; i < (int)SBoxes2.size(); i = i + 2) {
        blowfishEncryptRaw(*this, P);
        SBoxes2[i] = ((uint32_t)P[0] << 24) + ((uint32_t)P[1] << 16) + ((uint32_t)P[2] << 8) + P[3];
        SBoxes2[i + 1] =
            ((uint32_t)P[4] << 24) + ((uint32_t)P[5] << 16) + ((uint32_t)P[6] << 8) + P[7];
    }
    for (int i = 0; i < (int)SBoxes3.size(); i = i + 2) {
        blowfishEncryptRaw(*this, P);
        SBoxes3[i] = ((uint32_t)P[0] << 24) + ((uint32_t)P[1] << 16) + ((uint32_t)P[2] << 8) + P[3];
        SBoxes3[i + 1] =
            ((uint32_t)P[4] << 24) + ((uint32_t)P[5] << 16) + ((uint32_t)P[6] << 8) + P[7];
    }
    keySet = true;
}

size_t Blowfish::blockSize() const noexcept { return 8; }

std::vector<uint8_t> Blowfish::encrypt(std::span<const uint8_t> plt,
                                       std::span<const uint8_t> iv) const {
    (void)iv;
    return encryptMode(plt, BlockMode::ECB, Padding::PKCS7);
}

} // namespace block
