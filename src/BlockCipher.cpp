#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>

#include "block/BlockCipher.h"

namespace block {

namespace {

/* The largest block size of any cipher here (AES, Twofish and Serpent). */
constexpr size_t MAX_BLOCK = 16;

using Block = std::array<uint8_t, MAX_BLOCK>;

/* Precondition: src covers at least dst. */
void xorBlock(std::span<uint8_t> dst, std::span<const uint8_t> src) {
    for (size_t i = 0; i < std::min(src.size(), dst.size()); ++i)
        dst[i] ^= src[i];
}

void incrementCounter(std::span<uint8_t> ctr) {
    for (size_t i = ctr.size(); i-- > 0;)
        if (++ctr[i] != 0)
            break;
}

/* Copies one block into a fresh scratch block. */
Block loadBlock(std::span<const uint8_t> src) {
    Block b{};
    std::copy_n(src.begin(), src.size(), b.begin());
    return b;
}

/* The first n bytes of a scratch block as a span. */
std::span<uint8_t> blockSpan(Block &b, size_t n) { return std::span<uint8_t>(b).first(n); }

} // namespace

void BlockCipher::requireKey() const {
    if (!keySet)
        throw std::logic_error("key schedule is not initialized; call generateKeys first");
}

void BlockCipher::requireBlock(std::span<uint8_t> block) const {
    requireKey();
    if (block.size() != blockSize())
        throw std::invalid_argument("block must be exactly " + std::to_string(blockSize()) +
                                    " bytes, got " + std::to_string(block.size()));
}

void BlockCipher::requireBlockIV(std::span<const uint8_t> iv) const {
    if (iv.size() != blockSize())
        throw std::invalid_argument("IV must be exactly " + std::to_string(blockSize()) +
                                    " bytes, got " + std::to_string(iv.size()));
}

void BlockCipher::encryptECB(std::span<uint8_t> data) const {
    requireKey();
    const size_t bs = blockSize();
    for (size_t off = 0; off + bs <= data.size(); off += bs)
        encryptBlock(data.subspan(off, bs));
}

void BlockCipher::decryptECB(std::span<uint8_t> data) const {
    requireKey();
    const size_t bs = blockSize();
    for (size_t off = 0; off + bs <= data.size(); off += bs)
        decryptBlock(data.subspan(off, bs));
}

void BlockCipher::encryptCBC(std::span<uint8_t> data, std::span<const uint8_t> iv) const {
    requireKey();
    requireBlockIV(iv);
    const size_t bs = blockSize();
    std::span<const uint8_t> prev = iv;
    for (size_t off = 0; off + bs <= data.size(); off += bs) {
        auto blk = data.subspan(off, bs);
        xorBlock(blk, prev);
        encryptBlock(blk);
        prev = blk;
    }
}

void BlockCipher::decryptCBC(std::span<uint8_t> data, std::span<uint8_t> iv) const {
    requireKey();
    requireBlockIV(iv);
    const size_t bs = blockSize();
    for (size_t off = 0; off + bs <= data.size(); off += bs) {
        auto blk = data.subspan(off, bs);
        const Block cipherBlock = loadBlock(blk);
        decryptBlock(blk);
        xorBlock(blk, iv);
        std::copy_n(cipherBlock.begin(), bs, iv.begin());
    }
}

void BlockCipher::encryptPCBC(std::span<uint8_t> data, std::span<uint8_t> iv) const {
    requireKey();
    requireBlockIV(iv);
    const size_t bs = blockSize();
    for (size_t off = 0; off + bs <= data.size(); off += bs) {
        auto blk = data.subspan(off, bs);
        Block next = loadBlock(blk);
        xorBlock(blk, iv);
        encryptBlock(blk);
        xorBlock(next, blk);
        std::copy_n(next.begin(), bs, iv.begin());
    }
}

void BlockCipher::decryptPCBC(std::span<uint8_t> data, std::span<uint8_t> iv) const {
    requireKey();
    requireBlockIV(iv);
    const size_t bs = blockSize();
    for (size_t off = 0; off + bs <= data.size(); off += bs) {
        auto blk = data.subspan(off, bs);
        Block next = loadBlock(blk);
        decryptBlock(blk);
        xorBlock(blk, iv);
        xorBlock(next, blk);
        std::copy_n(next.begin(), bs, iv.begin());
    }
}

/* The keystream modes can take a short final block: the cipher is run once
   more and only the bytes that remain are XORed. The feedback value that
   would follow the truncated block is never used, so it does not have to be
   computed or padded. */
void BlockCipher::encryptCFB(std::span<uint8_t> data, std::span<const uint8_t> iv) const {
    requireKey();
    requireBlockIV(iv);
    const size_t bs = blockSize();
    Block reg = loadBlock(iv);
    size_t off = 0;
    for (; data.size() - off >= bs; off += bs) {
        auto blk = data.subspan(off, bs);
        encryptBlock(blockSpan(reg, bs));
        xorBlock(blk, blockSpan(reg, bs));
        std::copy_n(blk.begin(), bs, reg.begin());
    }
    if (off < data.size()) {
        encryptBlock(blockSpan(reg, bs));
        xorBlock(data.subspan(off), blockSpan(reg, data.size() - off));
    }
}

void BlockCipher::decryptCFB(std::span<uint8_t> data, std::span<const uint8_t> iv) const {
    requireKey();
    requireBlockIV(iv);
    const size_t bs = blockSize();
    Block reg = loadBlock(iv);
    size_t off = 0;
    for (; data.size() - off >= bs; off += bs) {
        auto blk = data.subspan(off, bs);
        encryptBlock(blockSpan(reg, bs));
        const Block cipherBlock = loadBlock(blk);
        xorBlock(blk, blockSpan(reg, bs));
        reg = cipherBlock;
    }
    if (off < data.size()) {
        encryptBlock(blockSpan(reg, bs));
        xorBlock(data.subspan(off), blockSpan(reg, data.size() - off));
    }
}

void BlockCipher::encryptOFB(std::span<uint8_t> data, std::span<const uint8_t> iv) const {
    requireKey();
    requireBlockIV(iv);
    const size_t bs = blockSize();
    Block reg = loadBlock(iv);
    size_t off = 0;
    for (; data.size() - off >= bs; off += bs) {
        encryptBlock(blockSpan(reg, bs));
        xorBlock(data.subspan(off, bs), blockSpan(reg, bs));
    }
    if (off < data.size()) {
        encryptBlock(blockSpan(reg, bs));
        xorBlock(data.subspan(off), blockSpan(reg, data.size() - off));
    }
}

void BlockCipher::decryptOFB(std::span<uint8_t> data, std::span<const uint8_t> iv) const {
    requireKey();
    encryptOFB(data, iv);
}

void BlockCipher::encryptCTR(std::span<uint8_t> data, std::span<const uint8_t> iv) const {
    requireKey();
    requireBlockIV(iv);
    const size_t bs = blockSize();
    Block ctr = loadBlock(iv);
    size_t off = 0;
    for (; data.size() - off >= bs; off += bs) {
        Block ks = ctr;
        encryptBlock(blockSpan(ks, bs));
        xorBlock(data.subspan(off, bs), blockSpan(ks, bs));
        incrementCounter(blockSpan(ctr, bs));
    }
    if (off < data.size()) {
        Block ks = ctr;
        encryptBlock(blockSpan(ks, bs));
        xorBlock(data.subspan(off), blockSpan(ks, bs));
    }
}

void BlockCipher::decryptCTR(std::span<uint8_t> data, std::span<const uint8_t> iv) const {
    requireKey();
    encryptCTR(data, iv);
}

/* Block modes pad before encryption. PKCS7, ANSIX923 and ISO78164 always add
   a block, even when the message is already aligned, so unpadding is
   unambiguous. Zeros only fills up to the next block boundary, matching the
   C and Python siblings: an aligned or empty message gets no extra block.
   None adds nothing. The keystream modes are length-preserving and ignore the
   padding argument. */
static bool needsPadding(BlockMode mode) {
    return mode == BlockMode::ECB || mode == BlockMode::CBC || mode == BlockMode::PCBC;
}

/* ECB takes no IV; every chained mode takes exactly one block. A wrong-sized
   IV used to be silently truncated or zero-extended, which made a caller's
   mistake look like a successful encryption. */
void BlockCipher::validateIV(std::span<const uint8_t> iv, BlockMode mode) const {
    if (mode == BlockMode::ECB) {
        if (!iv.empty())
            throw std::invalid_argument("ECB mode does not use an IV");
        return;
    }
    requireBlockIV(iv);
}

std::vector<uint8_t> BlockCipher::encryptMode(std::span<const uint8_t> plt, BlockMode mode,
                                              Padding padding, std::span<const uint8_t> iv) const {
    requireKey();
    validateIV(iv, mode);

    std::vector<uint8_t> out(plt.begin(), plt.end());
    std::vector<uint8_t> chain(iv.begin(), iv.end());

    const size_t bs = blockSize();
    if (needsPadding(mode)) {
        if (padding == Padding::None && out.size() % bs != 0)
            throw std::invalid_argument("Padding::None requires block-aligned input");
        const size_t missing =
            (padding == Padding::Zeros) ? (bs - out.size() % bs) % bs : missingFor(out.size(), bs);
        pad(out, missing, padding);
    }
    if (out.empty())
        return out;

    switch (mode) {
    case BlockMode::ECB:
        encryptECB(out);
        break;
    case BlockMode::CBC:
        encryptCBC(out, chain);
        break;
    case BlockMode::PCBC:
        encryptPCBC(out, chain);
        break;
    case BlockMode::CFB:
        encryptCFB(out, chain);
        break;
    case BlockMode::OFB:
        encryptOFB(out, chain);
        break;
    case BlockMode::CTR:
        encryptCTR(out, chain);
        break;
    }
    return out;
}

std::vector<uint8_t> BlockCipher::decryptMode(std::span<const uint8_t> plt, BlockMode mode,
                                              Padding padding, std::span<const uint8_t> iv) const {
    requireKey();
    validateIV(iv, mode);

    std::vector<uint8_t> out(plt.begin(), plt.end());
    std::vector<uint8_t> chain(iv.begin(), iv.end());

    const size_t bs = blockSize();
    if (out.empty()) {
        /* No ciphertext is valid only when the scheme does not need a
           padding block; a strict scheme must reject the empty message. */
        if (needsPadding(mode) && !unpad(out, padding, bs))
            throw std::invalid_argument("invalid padding");
        return out;
    }

    if (needsPadding(mode) && out.size() % bs != 0)
        throw std::invalid_argument("ciphertext is not block-aligned");

    switch (mode) {
    case BlockMode::ECB:
        decryptECB(out);
        break;
    case BlockMode::CBC:
        decryptCBC(out, chain);
        break;
    case BlockMode::PCBC:
        decryptPCBC(out, chain);
        break;
    case BlockMode::CFB:
        decryptCFB(out, chain);
        break;
    case BlockMode::OFB:
        decryptOFB(out, chain);
        break;
    case BlockMode::CTR:
        decryptCTR(out, chain);
        break;
    }
    if (needsPadding(mode) && !unpad(out, padding, bs))
        throw std::invalid_argument("invalid padding");
    return out;
}

namespace {

std::vector<uint8_t> readFile(const std::filesystem::path &path) {
    std::ifstream in(path, std::ios::binary);
    if (!in)
        throw std::runtime_error("cannot open " + path.string() + " for reading");
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(in),
                                std::istreambuf_iterator<char>());
}

void writeFile(const std::filesystem::path &path, std::span<const uint8_t> data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char *>(data.data()),
              static_cast<std::streamsize>(data.size()));
    if (!out)
        throw std::runtime_error("cannot write " + path.string());
}

} // namespace

void BlockCipher::encryptFile(const std::filesystem::path &path) const {
    requireKey();
    const std::vector<uint8_t> iv(mode == BlockMode::ECB ? 0 : blockSize(), 0xff);
    writeFile(path, encryptMode(readFile(path), mode, padding, iv));
}

void BlockCipher::decryptFile(const std::filesystem::path &path) const {
    requireKey();
    const std::vector<uint8_t> iv(mode == BlockMode::ECB ? 0 : blockSize(), 0xff);
    writeFile(path, decryptMode(readFile(path), mode, padding, iv));
}

} // namespace block
