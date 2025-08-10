#include "crypto_guard_ctx.h"

struct AesCipherParams {
    static const size_t KEY_SIZE = 32;             // AES-256 key size
    static const size_t IV_SIZE = 16;              // AES block size (IV length)
    const EVP_CIPHER *cipher = EVP_aes_256_cbc();  // Cipher algorithm

    int encrypt;                              // 1 for encryption, 0 for decryption
    std::array<unsigned char, KEY_SIZE> key;  // Encryption key
    std::array<unsigned char, IV_SIZE> iv;    // Initialization vector
};

AesCipherParams CreateChiperParamsFromPassword(std::string_view password) {
    AesCipherParams params;
    constexpr std::array<unsigned char, 8> salt = {'1', '2', '3', '4', '5', '6', '7', '8'};

    int result = EVP_BytesToKey(params.cipher, EVP_sha256(), salt.data(),
                                reinterpret_cast<const unsigned char *>(password.data()), password.size(), 1,
                                params.key.data(), params.iv.data());

    if (result == 0) {
        char buf[256];
        ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
        throw std::runtime_error(std::string("Failed to create a key from password: ") + buf);
    }

    return params;
}

namespace CryptoGuard {
constexpr std::size_t BUF_SIZE = 32;

class CryptoGuardCtx::Impl {
public:
    Impl() : ctx_{EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free} {}
    ~Impl() = default;

    void encrypt(std::istream &inStream, std::ostream &outStream, std::string_view password) {
        if (!inStream.good() || !outStream.good()) {
            throw std::runtime_error("encrypt stream problem");
        }

        ERR_clear_error();
        EVP_CIPHER_CTX_reset(ctx_.get());
        auto params = CreateChiperParamsFromPassword(password);
        params.encrypt = 1;

        // Инициализируем cipher
        int result =
            EVP_CipherInit_ex(ctx_.get(), params.cipher, nullptr, params.key.data(), params.iv.data(), params.encrypt);

        if (result != 1) {
            char buf[256];
            ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
            throw std::runtime_error(std::string("EVP_CipherInit_ex failed: ") + buf);
        }

        std::array<unsigned char, BUF_SIZE> inBuf{};
        std::array<unsigned char, BUF_SIZE + EVP_MAX_BLOCK_LENGTH> outBuf{};
        int outLen = 0;

        while (true) {
            inStream.read(reinterpret_cast<char *>(inBuf.data()), BUF_SIZE);
            std::streamsize bytesRead = inStream.gcount();
            if (bytesRead == 0) {
                if (inStream.eof()) {
                    break;
                }
                if (inStream.bad()) {
                    throw std::runtime_error("istream read failed");
                }
                continue;
            }

            ERR_clear_error();
            if (EVP_CipherUpdate(ctx_.get(), outBuf.data(), &outLen, inBuf.data(), static_cast<int>(bytesRead)) != 1) {
                char buf[256];
                ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
                throw std::runtime_error(std::string("EVP_CipherUpdate failed: ") + buf);
            }

            outStream.write(reinterpret_cast<char *>(outBuf.data()), outLen);
            if (!outStream.good())
                throw std::runtime_error("ostream write failed");
        }

        ERR_clear_error();
        if (EVP_CipherFinal_ex(ctx_.get(), outBuf.data(), &outLen) != 1) {
            char buf[256];
            ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
            throw std::runtime_error(std::string("EVP_CipherFinal_ex failed: ") + buf);
        }
        outStream.write(reinterpret_cast<char *>(outBuf.data()), outLen);

        if (!outStream.good()) {
            throw std::runtime_error("ostream write failed at final");
        }
    }

    void decrypt(std::istream &inStream, std::ostream &outStream, std::string_view password) {
        if (!inStream.good() || !outStream.good()) {
            throw std::runtime_error("decrypt stream problem");
        }

        ERR_clear_error();
        EVP_CIPHER_CTX_reset(ctx_.get());
        auto params = CreateChiperParamsFromPassword(password);
        params.encrypt = 0;

        // Инициализируем cipher
        int result =
            EVP_CipherInit_ex(ctx_.get(), params.cipher, nullptr, params.key.data(), params.iv.data(), params.encrypt);

        if (result != 1) {
            char buf[256];
            ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
            throw std::runtime_error(std::string("EVP_CipherInit_ex failed: ") + buf);
        }

        std::array<unsigned char, BUF_SIZE> inBuf{};
        std::array<unsigned char, BUF_SIZE + EVP_MAX_BLOCK_LENGTH> outBuf{};
        int outLen = 0;

        while (true) {
            inStream.read(reinterpret_cast<char *>(inBuf.data()), BUF_SIZE);
            std::streamsize bytesRead = inStream.gcount();
            if (bytesRead == 0) {
                if (inStream.eof()) {
                    break;
                }
                if (inStream.bad()) {
                    throw std::runtime_error("istream read failed");
                }
                continue;
            }

            ERR_clear_error();
            if (EVP_CipherUpdate(ctx_.get(), outBuf.data(), &outLen, inBuf.data(), static_cast<int>(bytesRead)) != 1) {
                char buf[256];
                ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
                throw std::runtime_error(std::string("EVP_CipherUpdate failed: ") + buf);
            }

            outStream.write(reinterpret_cast<char *>(outBuf.data()), outLen);
            if (!outStream.good()) {
                throw std::runtime_error("ostream write failed");
            }
        }

        ERR_clear_error();
        if (EVP_CipherFinal_ex(ctx_.get(), outBuf.data(), &outLen) != 1) {
            char buf[256];
            ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
            throw std::runtime_error(std::string("EVP_CipherFinal_ex failed: ") + buf);
        }
        outStream.write(reinterpret_cast<char *>(outBuf.data()), outLen);
        if (!outStream.good()) {
            throw std::runtime_error("ostream write failed at final");
        }
    }

    std::string checksum(std::istream &inStream) {
        if (!inStream) {
            throw std::runtime_error("Invalid input stream");
        }

        EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
        if (!mdctx) {
            throw std::runtime_error("EVP_MD_CTX_new failed");
        }

        unsigned char md_value[EVP_MAX_MD_SIZE];
        unsigned int md_len = 0;
        std::array<unsigned char, BUF_SIZE> inBuf{};

        if (EVP_DigestInit_ex(mdctx, EVP_sha256(), nullptr) != 1) {
            EVP_MD_CTX_free(mdctx);
            throw std::runtime_error("EVP_DigestInit_ex failed");
        }

        while (true) {
            inStream.read(reinterpret_cast<char *>(inBuf.data()), BUF_SIZE);
            std::streamsize bytesRead = inStream.gcount();
            if (bytesRead == 0) {
                if (inStream.eof())
                    break;
                if (inStream.bad()) {
                    EVP_MD_CTX_free(mdctx);
                    throw std::runtime_error("istream read error");
                }
            }
            if (EVP_DigestUpdate(mdctx, inBuf.data(), static_cast<size_t>(bytesRead)) != 1) {
                EVP_MD_CTX_free(mdctx);
                throw std::runtime_error("EVP_DigestUpdate failed");
            }
        }

        if (EVP_DigestFinal_ex(mdctx, md_value, &md_len) != 1) {
            EVP_MD_CTX_free(mdctx);
            throw std::runtime_error("EVP_DigestFinal_ex failed");
        }

        EVP_MD_CTX_free(mdctx);

        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        for (unsigned int i = 0; i < md_len; ++i) {
            oss << std::setw(2) << static_cast<unsigned int>(md_value[i]);
        }
        return oss.str();
    }

private:
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx_;
};

CryptoGuardCtx::CryptoGuardCtx() : impl_(std::make_unique<Impl>()) {}

CryptoGuardCtx::~CryptoGuardCtx() = default;

void CryptoGuardCtx::EncryptFile(std::istream &inStream, std::ostream &outStream, std::string_view password) {
    impl_->encrypt(inStream, outStream, password);
}

void CryptoGuardCtx::DecryptFile(std::istream &inStream, std::ostream &outStream, std::string_view password) {
    impl_->decrypt(inStream, outStream, password);
}

std::string CryptoGuardCtx::CalculateChecksum(std::istream &inStream) { return impl_->checksum(inStream); }

}  // namespace CryptoGuard
