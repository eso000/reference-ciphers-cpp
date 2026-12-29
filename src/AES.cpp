
#include <array>
#include <vector>
#include <string>
#include <stdexcept>

#include "block/AES.h"
#include <iterator>
#include "AES_data.h"
#include "bits.h"
#include "force_inline.h"

namespace block {

using namespace detail;
using namespace tables::aes;

/* The key schedule works on four-byte columns: rotate, SubBytes and XOR. */
FORCE_INLINE void aes_rotl4(std::span<uint8_t, 4> a) {
    uint8_t t = a[0];
    a[0] = a[1];
    a[1] = a[2];
    a[2] = a[3];
    a[3] = t;
}

FORCE_INLINE void aes_xor4(std::span<uint8_t, 4> a, std::span<const uint8_t, 4> b) {
    a[0] ^= b[0];
    a[1] ^= b[1];
    a[2] ^= b[2];
    a[3] ^= b[3];
}

FORCE_INLINE void aes_subBytes4(std::span<uint8_t, 4> a, const std::array<uint8_t, 256> &sbox) {
    a[0] = sbox[a[0]];
    a[1] = sbox[a[1]];
    a[2] = sbox[a[2]];
    a[3] = sbox[a[3]];
}

/* Loads the block into columns and applies the first round key. */
FORCE_INLINE void aes_firstRound(std::span<uint32_t, 4> cols, std::span<const uint8_t, 16> p,
                                 const AES &a, int k) {
    cols[0] = load32_be(p.subspan<0, 4>()) ^ a.Subkeys[k + 0];
    cols[1] = load32_be(p.subspan<4, 4>()) ^ a.Subkeys[k + 1];
    cols[2] = load32_be(p.subspan<8, 4>()) ^ a.Subkeys[k + 2];
    cols[3] = load32_be(p.subspan<12, 4>()) ^ a.Subkeys[k + 3];
}

/* SubBytes, ShiftRows, MixColumns and AddRoundKey through the T-tables. */
FORCE_INLINE void aes_round(std::span<const uint32_t, 4> col1, std::span<uint32_t, 4> col2,
                            const AES &a, int i) {
    col2[0] = MixRowCol0_data[byte0(col1[0])] ^ MixRowCol1_data[byte1(col1[1])] ^
              MixRowCol2_data[byte2(col1[2])] ^ MixRowCol3_data[byte3(col1[3])] ^ a.Subkeys[4 * i];
    col2[1] = MixRowCol0_data[byte0(col1[1])] ^ MixRowCol1_data[byte1(col1[2])] ^
              MixRowCol2_data[byte2(col1[3])] ^ MixRowCol3_data[byte3(col1[0])] ^
              a.Subkeys[4 * i + 1];
    col2[2] = MixRowCol0_data[byte0(col1[2])] ^ MixRowCol1_data[byte1(col1[3])] ^
              MixRowCol2_data[byte2(col1[0])] ^ MixRowCol3_data[byte3(col1[1])] ^
              a.Subkeys[4 * i + 2];
    col2[3] = MixRowCol0_data[byte0(col1[3])] ^ MixRowCol1_data[byte1(col1[0])] ^
              MixRowCol2_data[byte2(col1[1])] ^ MixRowCol3_data[byte3(col1[2])] ^
              a.Subkeys[4 * i + 3];
}

/* The last encryption step: SubBytes, ShiftRows, AddRoundKey and store. */
FORCE_INLINE void aes_lastRound(std::span<const uint32_t, 4> cols, std::span<uint8_t, 16> p,
                                const AES &a, int i) {
    p[0] = SBoxes_data[byte0(cols[0])] ^ (uint8_t)(a.Subkeys[i] >> 24);
    p[1] = SBoxes_data[byte1(cols[1])] ^ (uint8_t)(a.Subkeys[i] >> 16);
    p[2] = SBoxes_data[byte2(cols[2])] ^ (uint8_t)(a.Subkeys[i] >> 8);
    p[3] = SBoxes_data[byte3(cols[3])] ^ (uint8_t)a.Subkeys[i];

    p[4] = SBoxes_data[byte0(cols[1])] ^ (uint8_t)(a.Subkeys[i + 1] >> 24);
    p[5] = SBoxes_data[byte1(cols[2])] ^ (uint8_t)(a.Subkeys[i + 1] >> 16);
    p[6] = SBoxes_data[byte2(cols[3])] ^ (uint8_t)(a.Subkeys[i + 1] >> 8);
    p[7] = SBoxes_data[byte3(cols[0])] ^ (uint8_t)a.Subkeys[i + 1];

    p[8] = SBoxes_data[byte0(cols[2])] ^ (uint8_t)(a.Subkeys[i + 2] >> 24);
    p[9] = SBoxes_data[byte1(cols[3])] ^ (uint8_t)(a.Subkeys[i + 2] >> 16);
    p[10] = SBoxes_data[byte2(cols[0])] ^ (uint8_t)(a.Subkeys[i + 2] >> 8);
    p[11] = SBoxes_data[byte3(cols[1])] ^ (uint8_t)a.Subkeys[i + 2];

    p[12] = SBoxes_data[byte0(cols[3])] ^ (uint8_t)(a.Subkeys[i + 3] >> 24);
    p[13] = SBoxes_data[byte1(cols[0])] ^ (uint8_t)(a.Subkeys[i + 3] >> 16);
    p[14] = SBoxes_data[byte2(cols[1])] ^ (uint8_t)(a.Subkeys[i + 3] >> 8);
    p[15] = SBoxes_data[byte3(cols[2])] ^ (uint8_t)a.Subkeys[i + 3];
}

/* The last decryption step: AddRoundKey and store. */
FORCE_INLINE void aes_lastInvRound(std::span<const uint32_t, 4> cols, std::span<uint8_t, 16> p,
                                   const AES &a, int i) {
    p[0] = byte0(cols[0]) ^ (uint8_t)(a.Subkeys[i] >> 24);
    p[1] = byte1(cols[0]) ^ (uint8_t)(a.Subkeys[i] >> 16);
    p[2] = byte2(cols[0]) ^ (uint8_t)(a.Subkeys[i] >> 8);
    p[3] = byte3(cols[0]) ^ (uint8_t)a.Subkeys[i];

    p[4] = byte0(cols[1]) ^ (uint8_t)(a.Subkeys[i + 1] >> 24);
    p[5] = byte1(cols[1]) ^ (uint8_t)(a.Subkeys[i + 1] >> 16);
    p[6] = byte2(cols[1]) ^ (uint8_t)(a.Subkeys[i + 1] >> 8);
    p[7] = byte3(cols[1]) ^ (uint8_t)a.Subkeys[i + 1];

    p[8] = byte0(cols[2]) ^ (uint8_t)(a.Subkeys[i + 2] >> 24);
    p[9] = byte1(cols[2]) ^ (uint8_t)(a.Subkeys[i + 2] >> 16);
    p[10] = byte2(cols[2]) ^ (uint8_t)(a.Subkeys[i + 2] >> 8);
    p[11] = byte3(cols[2]) ^ (uint8_t)a.Subkeys[i + 2];

    p[12] = byte0(cols[3]) ^ (uint8_t)(a.Subkeys[i + 3] >> 24);
    p[13] = byte1(cols[3]) ^ (uint8_t)(a.Subkeys[i + 3] >> 16);
    p[14] = byte2(cols[3]) ^ (uint8_t)(a.Subkeys[i + 3] >> 8);
    p[15] = byte3(cols[3]) ^ (uint8_t)a.Subkeys[i + 3];
}

/* InvMixColumns, through the inverse T-tables. */
FORCE_INLINE void aes_invMixRows(std::span<const uint32_t, 4> coln1, std::span<uint32_t, 4> coln2) {
    coln2[0] = invMixRowCol0_data[byte0(coln1[0])] ^ invMixRowCol1_data[byte1(coln1[0])] ^
               invMixRowCol2_data[byte2(coln1[0])] ^ invMixRowCol3_data[byte3(coln1[0])];
    coln2[1] = invMixRowCol0_data[byte0(coln1[1])] ^ invMixRowCol1_data[byte1(coln1[1])] ^
               invMixRowCol2_data[byte2(coln1[1])] ^ invMixRowCol3_data[byte3(coln1[1])];
    coln2[2] = invMixRowCol0_data[byte0(coln1[2])] ^ invMixRowCol1_data[byte1(coln1[2])] ^
               invMixRowCol2_data[byte2(coln1[2])] ^ invMixRowCol3_data[byte3(coln1[2])];
    coln2[3] = invMixRowCol0_data[byte0(coln1[3])] ^ invMixRowCol1_data[byte1(coln1[3])] ^
               invMixRowCol2_data[byte2(coln1[3])] ^ invMixRowCol3_data[byte3(coln1[3])];
}

/* InvShiftRows and InvSubBytes in one pass. */
FORCE_INLINE void aes_invShiftRowsSB(std::span<const uint32_t, 4> cols1,
                                     std::span<uint32_t, 4> cols2) {
    cols2[0] = ((uint32_t)InvSBoxes_data[byte0(cols1[0])] << 24) |
               (InvSBoxes_data[byte1(cols1[3])] << 16) | (InvSBoxes_data[byte2(cols1[2])] << 8) |
               InvSBoxes_data[byte3(cols1[1])];
    cols2[1] = ((uint32_t)InvSBoxes_data[byte0(cols1[1])] << 24) |
               (InvSBoxes_data[byte1(cols1[0])] << 16) | (InvSBoxes_data[byte2(cols1[3])] << 8) |
               InvSBoxes_data[byte3(cols1[2])];
    cols2[2] = ((uint32_t)InvSBoxes_data[byte0(cols1[2])] << 24) |
               (InvSBoxes_data[byte1(cols1[1])] << 16) | (InvSBoxes_data[byte2(cols1[0])] << 8) |
               InvSBoxes_data[byte3(cols1[3])];
    cols2[3] = ((uint32_t)InvSBoxes_data[byte0(cols1[3])] << 24) |
               (InvSBoxes_data[byte1(cols1[2])] << 16) | (InvSBoxes_data[byte2(cols1[1])] << 8) |
               InvSBoxes_data[byte3(cols1[0])];
}

/* One inverse round, in place on col1: AddRoundKey, InvMixColumns, then
   InvShiftRows and InvSubBytes. col2 is scratch. */
FORCE_INLINE void aes_invRound(std::span<uint32_t, 4> col1, std::span<uint32_t, 4> col2,
                               const AES &a, int i) {
    col1[0] ^= a.Subkeys[4 * i];
    col1[1] ^= a.Subkeys[4 * i + 1];
    col1[2] ^= a.Subkeys[4 * i + 2];
    col1[3] ^= a.Subkeys[4 * i + 3];
    aes_invMixRows(col1, col2);
    aes_invShiftRowsSB(col2, col1);
}

uint8_t AES::GFMult(int i, uint8_t s) const {
    switch (i) {
    case 1:
        return s;
    case 2:
        return GF2_data[s];
    case 3:
        return GF3_data[s];
    case 9:
        return GF9_data[s];
    case 11:
        return GF11_data[s];
    case 13:
        return GF13_data[s];
    case 14:
        return GF14_data[s];
    default:
        return 0;
    }
}

void AES::generateKeys(std::span<const uint8_t> key) {
    keySet = false;
    /* AES takes a 128, 192 or 256-bit key, i.e. 16, 24 or 32 bytes. Any
       other length is rejected, never padded or truncated into a size
       the caller did not ask for. */
    if (key.size() != 16 && key.size() != 24 && key.size() != 32)
        throw std::invalid_argument("AES key must be 16, 24 or 32 bytes, got " +
                                    std::to_string(key.size()));

    int N = (int)key.size() / 4;
    int R = 1;
    if (N == 4)
        R = 11;
    if (N == 6)
        R = 13;
    if (N == 8)
        R = 15;

    std::vector<std::array<uint8_t, 4>> W;
    for (size_t i = 0; i < key.size(); i += 4)
        W.push_back({key[i], key[i + 1], key[i + 2], key[i + 3]});

    std::array<uint8_t, 4> rcon{1, 0, 0, 0};
    std::array<uint8_t, 4> temp{};
    for (int x = N; x < 4 * R; ++x) {
        temp = W[x - 1];
        if (x % N == 0) {
            if (x - N > 0) {
                if (rcon[0] < 128) {
                    rcon[0] = 2 * rcon[0];
                } else {
                    rcon[0] = (2 * rcon[0]) ^ 0x11B;
                }
            }
            aes_rotl4(temp);
            aes_subBytes4(temp, SBoxes_data);
            aes_xor4(temp, rcon);
            aes_xor4(temp, W[x - N]);
            W.push_back(temp);
        } else if (N > 6 && x % N == 4) {
            aes_subBytes4(temp, SBoxes_data);
            aes_xor4(temp, W[x - N]);
            W.push_back(temp);
        } else {
            aes_xor4(temp, W[x - N]);
            W.push_back(temp);
        }
    }
    Subkeys.clear();
    for (int i = 0; i < 4 * R; ++i)
        Subkeys.push_back(((uint32_t)W[i][0] << 24) | ((uint32_t)W[i][1] << 16) |
                          ((uint32_t)W[i][2] << 8) | W[i][3]);
    keySet = true;
}

void AES::encrypt_block128(std::span<uint8_t, 16> p) const {
    std::array<uint32_t, 4> columnA{};
    std::array<uint32_t, 4> columnB{};

    aes_firstRound(columnA, p, *this, 0);
    aes_round(columnA, columnB, *this, 1);
    aes_round(columnB, columnA, *this, 2);
    aes_round(columnA, columnB, *this, 3);
    aes_round(columnB, columnA, *this, 4);
    aes_round(columnA, columnB, *this, 5);
    aes_round(columnB, columnA, *this, 6);
    aes_round(columnA, columnB, *this, 7);
    aes_round(columnB, columnA, *this, 8);
    aes_round(columnA, columnB, *this, 9);
    aes_lastRound(columnB, p, *this, 40);
}

void AES::encrypt_block192(std::span<uint8_t, 16> p) const {
    std::array<uint32_t, 4> columnA{};
    std::array<uint32_t, 4> columnB{};

    aes_firstRound(columnA, p, *this, 0);
    aes_round(columnA, columnB, *this, 1);
    aes_round(columnB, columnA, *this, 2);
    aes_round(columnA, columnB, *this, 3);
    aes_round(columnB, columnA, *this, 4);
    aes_round(columnA, columnB, *this, 5);
    aes_round(columnB, columnA, *this, 6);
    aes_round(columnA, columnB, *this, 7);
    aes_round(columnB, columnA, *this, 8);
    aes_round(columnA, columnB, *this, 9);
    aes_round(columnB, columnA, *this, 10);
    aes_round(columnA, columnB, *this, 11);
    aes_lastRound(columnB, p, *this, 48);
}

void AES::encrypt_block256(std::span<uint8_t, 16> p) const {
    std::array<uint32_t, 4> columnA{};
    std::array<uint32_t, 4> columnB{};

    aes_firstRound(columnA, p, *this, 0);
    aes_round(columnA, columnB, *this, 1);
    aes_round(columnB, columnA, *this, 2);
    aes_round(columnA, columnB, *this, 3);
    aes_round(columnB, columnA, *this, 4);
    aes_round(columnA, columnB, *this, 5);
    aes_round(columnB, columnA, *this, 6);
    aes_round(columnA, columnB, *this, 7);
    aes_round(columnB, columnA, *this, 8);
    aes_round(columnA, columnB, *this, 9);
    aes_round(columnB, columnA, *this, 10);
    aes_round(columnA, columnB, *this, 11);
    aes_round(columnB, columnA, *this, 12);
    aes_round(columnA, columnB, *this, 13);
    aes_lastRound(columnB, p, *this, 56);
}

void AES::decrypt_block128(std::span<uint8_t, 16> p) const {
    std::array<uint32_t, 4> columnA{};
    std::array<uint32_t, 4> columnB{};

    aes_firstRound(columnB, p, *this, 40);
    aes_invShiftRowsSB(columnB, columnA);
    aes_invRound(columnA, columnB, *this, 9);
    aes_invRound(columnA, columnB, *this, 8);
    aes_invRound(columnA, columnB, *this, 7);
    aes_invRound(columnA, columnB, *this, 6);
    aes_invRound(columnA, columnB, *this, 5);
    aes_invRound(columnA, columnB, *this, 4);
    aes_invRound(columnA, columnB, *this, 3);
    aes_invRound(columnA, columnB, *this, 2);
    aes_invRound(columnA, columnB, *this, 1);
    aes_lastInvRound(columnA, p, *this, 0);
}

void AES::decrypt_block192(std::span<uint8_t, 16> p) const {
    std::array<uint32_t, 4> columnA{};
    std::array<uint32_t, 4> columnB{};

    aes_firstRound(columnB, p, *this, 48);
    aes_invShiftRowsSB(columnB, columnA);
    aes_invRound(columnA, columnB, *this, 11);
    aes_invRound(columnA, columnB, *this, 10);
    aes_invRound(columnA, columnB, *this, 9);
    aes_invRound(columnA, columnB, *this, 8);
    aes_invRound(columnA, columnB, *this, 7);
    aes_invRound(columnA, columnB, *this, 6);
    aes_invRound(columnA, columnB, *this, 5);
    aes_invRound(columnA, columnB, *this, 4);
    aes_invRound(columnA, columnB, *this, 3);
    aes_invRound(columnA, columnB, *this, 2);
    aes_invRound(columnA, columnB, *this, 1);
    aes_lastInvRound(columnA, p, *this, 0);
}

void AES::decrypt_block256(std::span<uint8_t, 16> p) const {
    std::array<uint32_t, 4> columnA{};
    std::array<uint32_t, 4> columnB{};

    aes_firstRound(columnB, p, *this, 56);
    aes_invShiftRowsSB(columnB, columnA);
    aes_invRound(columnA, columnB, *this, 13);
    aes_invRound(columnA, columnB, *this, 12);
    aes_invRound(columnA, columnB, *this, 11);
    aes_invRound(columnA, columnB, *this, 10);
    aes_invRound(columnA, columnB, *this, 9);
    aes_invRound(columnA, columnB, *this, 8);
    aes_invRound(columnA, columnB, *this, 7);
    aes_invRound(columnA, columnB, *this, 6);
    aes_invRound(columnA, columnB, *this, 5);
    aes_invRound(columnA, columnB, *this, 4);
    aes_invRound(columnA, columnB, *this, 3);
    aes_invRound(columnA, columnB, *this, 2);
    aes_invRound(columnA, columnB, *this, 1);
    aes_lastInvRound(columnA, p, *this, 0);
}

size_t AES::blockSize() const noexcept { return 16; }

void AES::encryptBlock(std::span<uint8_t> block) const {
    requireBlock(block);
    switch (Subkeys.size()) {
    case 60:
        encrypt_block256(block.first<16>());
        break;
    case 52:
        encrypt_block192(block.first<16>());
        break;
    case 44:
        encrypt_block128(block.first<16>());
        break;
    }
}

void AES::decryptBlock(std::span<uint8_t> block) const {
    requireBlock(block);
    switch (Subkeys.size()) {
    case 60:
        decrypt_block256(block.first<16>());
        break;
    case 52:
        decrypt_block192(block.first<16>());
        break;
    case 44:
        decrypt_block128(block.first<16>());
        break;
    }
}

std::vector<uint8_t> AES::encrypt(std::span<const uint8_t> plt) const {
    return encryptMode(plt, BlockMode::ECB, Padding::PKCS7);
}

std::vector<uint8_t> AES::decrypt(std::span<const uint8_t> plt) const {
    return decryptMode(plt, BlockMode::ECB, Padding::PKCS7);
}

} // namespace block
