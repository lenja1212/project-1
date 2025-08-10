#include "cmd_options.h"
#include "crypto_guard_ctx.h"
#include <fstream>
#include <iostream>
#include <print>
#include <stdexcept>
#include <string>

int main(int argc, char *argv[]) {
    try {
        CryptoGuard::ProgramOptions options;
        options.Parse(argc, argv);

        using COMMAND_TYPE = CryptoGuard::ProgramOptions::COMMAND_TYPE;
        CryptoGuard::CryptoGuardCtx cryptoCtx;

        switch (options.GetCommand()) {
        case COMMAND_TYPE::ENCRYPT: {
            std::ifstream inFile(options.GetInputFile(), std::ios::binary);
            std::ofstream outFile(options.GetOutputFile(), std::ios::binary);
            if (!inFile || !outFile) {
                throw std::runtime_error("Failed to open input or output file");
            }
            cryptoCtx.EncryptFile(inFile, outFile, options.GetPassword());
            std::print("File encrypted successfully\n");
            break;
        }

        case COMMAND_TYPE::DECRYPT: {
            std::ifstream inFile(options.GetInputFile(), std::ios::binary);
            std::ofstream outFile(options.GetOutputFile(), std::ios::binary);
            if (!inFile || !outFile) {
                throw std::runtime_error("Failed to open input or output file");
            }
            cryptoCtx.DecryptFile(inFile, outFile, options.GetPassword());
            std::print("File decrypted successfully\n");
            break;
        }

        case COMMAND_TYPE::CHECKSUM: {
            std::ifstream inFile(options.GetInputFile(), std::ios::binary);
            if (!inFile) {
                throw std::runtime_error("Failed to open input file");
            }
            std::string sum = cryptoCtx.CalculateChecksum(inFile);
            std::print("Checksum: {}\n", sum);
            break;
        }

        default:
            throw std::runtime_error{"Unsupported command"};
        }

    } catch (const std::exception &e) {
        std::print(std::cerr, "Error: {}\n", e.what());
        return 1;
    }

    return 0;
}
