#include "cmd_options.h"
#include <gtest/gtest.h>

TEST(ProgramOptions, ParsesEncryptCorrectly) {
    const char *argv[] = {"CryptoGuard", "--command", "encrypt",    "--input", "in.txt",
                          "--output",    "out.txt",   "--password", "secret"};
    int argc = sizeof(argv) / sizeof(argv[0]);
    CryptoGuard::ProgramOptions opts;
    ASSERT_NO_THROW(opts.Parse(argc, const_cast<char **>(argv)));
    EXPECT_EQ(opts.GetCommand(), CryptoGuard::ProgramOptions::COMMAND_TYPE::ENCRYPT);
    EXPECT_EQ(opts.GetInputFile(), "in.txt");
    EXPECT_EQ(opts.GetOutputFile(), "out.txt");
    EXPECT_EQ(opts.GetPassword(), "secret");
}

TEST(ProgramOptions, MissingPasswordThrowsForEncrypt) {
    const char *argv[] = {"CryptoGuard", "--command", "encrypt", "--input", "in.txt", "--output", "out.txt"};
    int argc = sizeof(argv) / sizeof(argv[0]);
    CryptoGuard::ProgramOptions opts;
    EXPECT_THROW(opts.Parse(argc, const_cast<char **>(argv)), std::exception);
}

TEST(ProgramOptions, ChecksumNeedsOnlyInput) {
    const char *argv[] = {"CryptoGuard", "--command", "checksum", "--input", "file.txt"};
    int argc = sizeof(argv) / sizeof(argv[0]);
    CryptoGuard::ProgramOptions opts;
    EXPECT_NO_THROW(opts.Parse(argc, const_cast<char **>(argv)));
    EXPECT_EQ(opts.GetCommand(), CryptoGuard::ProgramOptions::COMMAND_TYPE::CHECKSUM);
    EXPECT_EQ(opts.GetInputFile(), "file.txt");
    EXPECT_EQ(opts.GetOutputFile(), "");
    EXPECT_EQ(opts.GetPassword(), "");
}

TEST(ProgramOptions, ExtraPasswordForChecksumThrows) {
    const char *argv[] = {"CryptoGuard", "--command", "checksum", "--input", "file.txt", "--password", "hackme"};
    int argc = sizeof(argv) / sizeof(argv[0]);
    CryptoGuard::ProgramOptions opts;
    EXPECT_THROW(opts.Parse(argc, const_cast<char **>(argv)), std::exception);
}

TEST(ProgramOptions, InvalidCommandThrows) {
    const char *argv[] = {"CryptoGuard", "--command", "foobar", "--input", "file.txt"};
    int argc = sizeof(argv) / sizeof(argv[0]);
    CryptoGuard::ProgramOptions opts;
    EXPECT_THROW(opts.Parse(argc, const_cast<char **>(argv)), std::exception);
}

TEST(ProgramOptions, HelpSkipsRequiredChecks) {
    const char *argv[] = {"CryptoGuard", "--help"};
    int argc = sizeof(argv) / sizeof(argv[0]);
    CryptoGuard::ProgramOptions opts;
    EXPECT_NO_THROW(opts.Parse(argc, const_cast<char **>(argv)));
}
