#pragma once
#include <vector>
#include <cstdint>
#include <windows.h>
#include <bcrypt.h>
#include <string>

class BcryptAlgo {
public:
    BcryptAlgo() : h_(NULL) {}
    ~BcryptAlgo() { if (h_) BCryptCloseAlgorithmProvider(h_, 0); }
    bool Open(const wchar_t* alg, const wchar_t* impl = NULL, DWORD flags = 0);
    BCRYPT_ALG_HANDLE Get() const { return h_; }
private:
    BCRYPT_ALG_HANDLE h_;
};

struct RsaKeyPair {
    BCRYPT_KEY_HANDLE hKey = NULL;
    ~RsaKeyPair();
    bool Generate();
    bool Encrypt(const uint8_t* data, DWORD dataLen, std::vector<uint8_t>& out) const;
    bool Decrypt(const uint8_t* data, DWORD dataLen, std::vector<uint8_t>& out) const;
    std::vector<uint8_t> ExportPublicBlob() const;
};

struct AesGcmKey {
    BCRYPT_KEY_HANDLE hKey = NULL;
    BCRYPT_ALG_HANDLE hAlgo = NULL;
    ~AesGcmKey();
    bool SetKey(const uint8_t* key, DWORD keyLen);
    bool Encrypt(const uint8_t* pt, DWORD ptLen, const uint8_t* iv, DWORD ivLen,
                 std::vector<uint8_t>& ct, std::vector<uint8_t>& tag) const;
    bool Decrypt(const uint8_t* ct, DWORD ctLen, const uint8_t* iv, DWORD ivLen,
                 const uint8_t* tag, DWORD tagLen, std::vector<uint8_t>& pt) const;
};

std::vector<uint8_t> PemToDer(const std::string& pem);
std::vector<uint8_t> BcryptPubKeyToSpiDer(const std::vector<uint8_t>& bcryptBlob);
BCRYPT_KEY_HANDLE SpiDerToBcrypt(const std::vector<uint8_t>& der, BCRYPT_ALG_HANDLE hRsaAlgo);
std::string Base64Encode(const std::vector<uint8_t>& data);
// Decode a base64url-encoded string (JWT-style: - instead of +, _ instead of /).
// Returns the decoded bytes as a std::string (may contain nulls if binary).
std::string Base64UrlDecodeToString(const std::string& b64url);
std::vector<uint8_t> GenerateRandomBytes(DWORD len);
