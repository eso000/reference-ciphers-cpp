#pragma once

#include <cstdint>
#include <vector>
#include <span>

#include "block/BlockCipher.h"

namespace block {

class Serpent final : public BlockCipher {
  public:
    std::vector<uint32_t> Subkeys;

    /* Precondition: x covers exactly four words. */
    void applySBox(std::span<uint32_t> x, int n) const;

    void applyInvSBox(std::span<uint32_t> x, int n) const;

    void generateKeys(std::span<const uint8_t> key);

    void encrypt_block(std::span<uint8_t, 16> block) const;

    void decrypt_block(std::span<uint8_t, 16> block) const;

    size_t blockSize() const noexcept override;

    void encryptBlock(std::span<uint8_t> block) const override;

    void decryptBlock(std::span<uint8_t> block) const override;

    std::vector<uint8_t> encrypt(std::span<const uint8_t> plt) const;

    std::vector<uint8_t> decrypt(std::span<const uint8_t> plt) const;
};

} // namespace block
