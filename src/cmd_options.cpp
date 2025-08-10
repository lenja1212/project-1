#include "cmd_options.h"
#include <iostream>
namespace CryptoGuard {

ProgramOptions::ProgramOptions() : desc_("Allowed options") {
    desc_.add_options()("help,h", "produce help message")(
        "command,c", po::value<ProgramOptions::COMMAND_TYPE>(&command_)->required(),
        "encrypt|decrypt|checksum")("input,i", po::value<std::string>(&inputFile_)->required(),
                                    "input")("output,o", po::value<std::string>(&outputFile_),
                                             "output")("password,p", po::value<std::string>(&password_), "password");
}

ProgramOptions::~ProgramOptions() = default;

void ProgramOptions::Parse(int argc, char *argv[]) {
    po::variables_map vm;
    po::store(po::parse_command_line(argc, argv, desc_), vm);

    if (vm.count("help")) {
        std::cout << desc_ << std::endl;
        return;
    }

    po::notify(vm);

    if (command_ == COMMAND_TYPE::ENCRYPT || command_ == COMMAND_TYPE::DECRYPT) {
        if (!vm.count("output")) {
            throw po::required_option("output");
        }
        if (!vm.count("password")) {
            throw po::required_option("password");
        }
    } else if (command_ == COMMAND_TYPE::CHECKSUM) {
        if (vm.count("output")) {
            throw std::runtime_error("Option '--output' is not allowed with command 'checksum'");
        }
        if (vm.count("password")) {
            throw std::runtime_error("Option '--password' is not allowed with command 'checksum'");
        }
    }
}

}  // namespace CryptoGuard
