#pragma once

#include <cstdint>
#include <vector>
#include <span>

#include "block/BlockCipher.h"

namespace block {

class AES final : public BlockCipher {
  public:
    std::vector<uint32_t> Subkeys;

    uint8_t GFMult(int i, uint8_t s) const;

    void generateKeys(std::span<const uint8_t> key);

    void encrypt_block128(std::span<uint8_t, 16> p) const;

    void encrypt_block192(std::span<uint8_t, 16> p) const;

    void encrypt_block256(std::span<uint8_t, 16> p) const;

    void decrypt_block128(std::span<uint8_t, 16> p) const;

    void decrypt_block192(std::span<uint8_t, 16> p) const;

    void decrypt_block256(std::span<uint8_t, 16> p) const;

    size_t blockSize() const noexcept override;

    void encryptBlock(std::span<uint8_t> block) const override;

    void decryptBlock(std::span<uint8_t> block) const override;

    std::vector<uint8_t> encrypt(std::span<const uint8_t> plt) const;

    std::vector<uint8_t> decrypt(std::span<const uint8_t> plt) const;
};

} // namespace block
