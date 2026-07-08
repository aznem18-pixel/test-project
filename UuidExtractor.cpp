#include "UuidExtractor.h"
#include <cctype>

bool FindUuidInBytes(const std::vector<uint8_t>& data, std::string& outUuid) {
    const char* pattern = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx";
    size_t patLen = 36;
    if (data.size() < patLen) return false;
    for (size_t i = 0; i <= data.size() - patLen; ++i) {
        bool match = true;
        for (size_t j = 0; j < patLen; ++j) {
            char c = static_cast<char>(data[i + j]);
            if (pattern[j] == 'x') {
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
                    match = false;
                    break;
                }
            } else if (c != pattern[j]) {
                match = false;
                break;
            }
        }
        if (match) {
            outUuid.assign(reinterpret_cast<const char*>(&data[i]), patLen);
            return true;
        }
    }
    return false;
}
