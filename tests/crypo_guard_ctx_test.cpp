#include "crypto_guard_ctx.h"
#include <gtest/gtest.h>
#include <sstream>

using namespace CryptoGuard;

TEST(CryptoGuardCtx, EncryptChangesData) {
    CryptoGuardCtx ctx;
    std::istringstream in("hello world");
    std::ostringstream out;
    ctx.EncryptFile(in, out, "pass");
    EXPECT_NE(out.str(), std::string("hello world"));
}

TEST(CryptoGuardCtx, EncryptBadOutputThrows) {
    CryptoGuardCtx ctx;
    std::istringstream in("abc");
    std::ostringstream out;
    out.setstate(std::ios::badbit);
    EXPECT_THROW(ctx.EncryptFile(in, out, "pass"), std::runtime_error);
}

TEST(CryptoGuardCtx, RoundTripEncryptDecrypt) {
    const std::string pass = "secret";
    CryptoGuardCtx ctx;
    std::istringstream in("The quick brown fox");
    std::ostringstream enc;
    ctx.EncryptFile(in, enc, pass);

    std::istringstream enc_in(enc.str());
    std::ostringstream dec;
    ctx.DecryptFile(enc_in, dec, pass);

    EXPECT_EQ(dec.str(), std::string("The quick brown fox"));
}

TEST(CryptoGuardCtx, DecryptWrongPasswordThrows) {
    const std::string pass1 = "pass1", pass2 = "pass2";
    CryptoGuardCtx ctx1;
    std::istringstream in("data");
    std::ostringstream enc;
    ctx1.EncryptFile(in, enc, pass1);

    CryptoGuardCtx ctx2;
    std::istringstream enc_in(enc.str());
    std::ostringstream dec;
    EXPECT_THROW(ctx2.DecryptFile(enc_in, dec, pass2), std::runtime_error);
}

TEST(CryptoGuardCtx, DecryptBadOutputThrows) {
    CryptoGuardCtx ctx;
    std::istringstream in("1234567890");
    std::ostringstream enc;
    ctx.EncryptFile(in, enc, "pass");

    std::istringstream enc_in(enc.str());
    std::ostringstream out;
    out.setstate(std::ios::badbit);
    EXPECT_THROW(ctx.DecryptFile(enc_in, out, "pass"), std::runtime_error);
}

TEST(CryptoGuardCtx, ChecksumKnownVectors) {
    CryptoGuardCtx ctx;
    {
        std::istringstream in("");
        EXPECT_EQ(ctx.CalculateChecksum(in), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }
    {
        std::istringstream in("abc");
        EXPECT_EQ(ctx.CalculateChecksum(in), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}