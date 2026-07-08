#include "Crypto.h"
#include "ConsoleLogger.h"
#include <stdexcept>
#include <algorithm>
#include <vector>
#include <sstream>
#include <cstring>
#include <wincrypt.h>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

bool BcryptAlgo::Open(const wchar_t* alg, const wchar_t* impl, DWORD flags) {
    NTSTATUS st = BCryptOpenAlgorithmProvider(&h_, alg, impl, flags);
    if (st < 0) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "BCryptOpen: %08x", st);
        return false;
    }
    return true;
}

RsaKeyPair::~RsaKeyPair() {
    if (hKey) BCryptDestroyKey(hKey);
}

bool RsaKeyPair::Generate() {
    BcryptAlgo rsaAlgo;
    if (!rsaAlgo.Open(BCRYPT_RSA_ALGORITHM)) return false;
    BCRYPT_KEY_HANDLE key = NULL;
    NTSTATUS st = BCryptGenerateKeyPair(rsaAlgo.Get(), &key, 2048, 0);
    if (st < 0) { ConsoleLogger::Instance().Log(LOG_ERROR, "BCryptGenerateKeyPair: %08x", st); return false; }
    st = BCryptFinalizeKeyPair(key, 0);
    if (st < 0) { ConsoleLogger::Instance().Log(LOG_ERROR, "BCryptFinalizeKeyPair: %08x", st); BCryptDestroyKey(key); return false; }
    hKey = key;
    return true;
}

std::vector<uint8_t> RsaKeyPair::ExportPublicBlob() const {
    if (!hKey) return {};
    DWORD size = 0;
    BCryptExportKey(hKey, NULL, BCRYPT_PUBLIC_KEY_BLOB, NULL, 0, &size, 0);
    std::vector<uint8_t> blob(size);
    NTSTATUS st = BCryptExportKey(hKey, NULL, BCRYPT_PUBLIC_KEY_BLOB, blob.data(), (DWORD)blob.size(), &size, 0);
    if (st < 0) { ConsoleLogger::Instance().Log(LOG_ERROR, "BCryptExportKey: %08x", st); return {}; }
    return blob;
}

bool RsaKeyPair::Encrypt(const uint8_t* data, DWORD dataLen, std::vector<uint8_t>& out) const {
    if (!hKey) return false;
    BcryptAlgo sha512;
    if (!sha512.Open(BCRYPT_SHA512_ALGORITHM)) return false;
    BCRYPT_OAEP_PADDING_INFO oaep = { BCRYPT_SHA512_ALGORITHM, NULL, 0 };
    DWORD result = 0;
    DWORD outSize = 256;
    out.resize(outSize);
    NTSTATUS st = BCryptEncrypt(hKey, (PUCHAR)data, dataLen, &oaep, NULL, 0, out.data(), outSize, &result, BCRYPT_PAD_OAEP);
    if (st < 0) { ConsoleLogger::Instance().Log(LOG_ERROR, "RSA Encrypt: %08x", st); return false; }
    out.resize(result);
    return true;
}

bool RsaKeyPair::Decrypt(const uint8_t* data, DWORD dataLen, std::vector<uint8_t>& out) const {
    if (!hKey) return false;
    BcryptAlgo sha512;
    if (!sha512.Open(BCRYPT_SHA512_ALGORITHM)) return false;
    BCRYPT_OAEP_PADDING_INFO oaep = { BCRYPT_SHA512_ALGORITHM, NULL, 0 };
    DWORD result = 0;
    DWORD outSize = 256;
    out.resize(outSize);
    NTSTATUS st = BCryptDecrypt(hKey, (PUCHAR)data, dataLen, &oaep, NULL, 0, out.data(), outSize, &result, BCRYPT_PAD_OAEP);
    if (st < 0) { ConsoleLogger::Instance().Log(LOG_ERROR, "RSA Decrypt failed: %08x", st); return false; }
    out.resize(result);
    return true;
}

AesGcmKey::~AesGcmKey() {
    if (hKey) BCryptDestroyKey(hKey);
    if (hAlgo) BCryptCloseAlgorithmProvider(hAlgo, 0);
}

bool AesGcmKey::SetKey(const uint8_t* key, DWORD keyLen) {
    NTSTATUS st = BCryptOpenAlgorithmProvider(&hAlgo, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (st < 0) { ConsoleLogger::Instance().Log(LOG_ERROR, "AES open failed: %08x", st); return false; }
    st = BCryptSetProperty(hAlgo, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, (DWORD)(sizeof(BCRYPT_CHAIN_MODE_GCM)), 0);
    if (st < 0) { ConsoleLogger::Instance().Log(LOG_ERROR, "AES GCM mode set failed: %08x", st); BCryptCloseAlgorithmProvider(hAlgo, 0); hAlgo = NULL; return false; }
    st = BCryptGenerateSymmetricKey(hAlgo, &hKey, NULL, 0, (PUCHAR)key, keyLen, 0);
    if (st < 0) { ConsoleLogger::Instance().Log(LOG_ERROR, "AES key import failed: %08x", st); BCryptCloseAlgorithmProvider(hAlgo, 0); hAlgo = NULL; return false; }
    return true;
}

bool AesGcmKey::Encrypt(const uint8_t* pt, DWORD ptLen, const uint8_t* iv, DWORD ivLen,
                        std::vector<uint8_t>& ct, std::vector<uint8_t>& tag) const {
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO gcm;
    ZeroMemory(&gcm, sizeof(gcm));
    gcm.cbSize = sizeof(gcm);
    gcm.dwInfoVersion = 1;
    gcm.pbNonce = (PUCHAR)iv; gcm.cbNonce = ivLen;
    gcm.pbAuthData = NULL; gcm.cbAuthData = 0;
    tag.resize(16); gcm.pbTag = tag.data(); gcm.cbTag = 16;
    gcm.pbMacContext = NULL; gcm.cbMacContext = 0;
    gcm.cbAAD = 0;
    gcm.cbData = ptLen;
    gcm.dwFlags = 0;
    ct.resize(ptLen);
    DWORD result = 0;
    NTSTATUS st = BCryptEncrypt(hKey, (PUCHAR)pt, ptLen, &gcm, NULL, 0, ct.data(), (DWORD)ct.size(), &result, 0);
    if (st < 0) { ConsoleLogger::Instance().Log(LOG_ERROR, "AES-GCM Encrypt failed: %08x", st); return false; }
    ct.resize(result);
    return true;
}

bool AesGcmKey::Decrypt(const uint8_t* ct, DWORD ctLen, const uint8_t* iv, DWORD ivLen,
                        const uint8_t* tag, DWORD tagLen, std::vector<uint8_t>& pt) const {
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO gcm;
    ZeroMemory(&gcm, sizeof(gcm));
    gcm.cbSize = sizeof(gcm);
    gcm.dwInfoVersion = 1;
    gcm.pbNonce = (PUCHAR)iv; gcm.cbNonce = ivLen;
    gcm.pbAuthData = NULL; gcm.cbAuthData = 0;
    gcm.pbTag = (PUCHAR)tag; gcm.cbTag = tagLen;
    pt.resize(ctLen);
    DWORD result = 0;
    // dwFlags=0 is standard single-call GCM decryption. BCrypt verifies the
    // authentication tag automatically when pbTag/cbTag are set in the gcm struct.
    // STATUS_AUTH_TAG_MISMATCH (0xC000A002) is returned if verification fails.
    NTSTATUS st = BCryptDecrypt(hKey, (PUCHAR)ct, ctLen, &gcm, NULL, 0, pt.data(), (DWORD)pt.size(), &result, 0);
    if (st < 0) { ConsoleLogger::Instance().Log(LOG_ERROR, "AES-GCM Decrypt failed: %08x", st); return false; }
    pt.resize(result);
    return true;
}

std::vector<uint8_t> PemToDer(const std::string& pem) {
    std::string base64;
    std::istringstream stream(pem);
    std::string line;
    while (std::getline(stream, line)) {
        if (line.find("-----BEGIN") != std::string::npos) continue;
        if (line.find("-----END") != std::string::npos) continue;
        if (line.find('\r') != std::string::npos)
            line.erase(std::remove(line.begin(), line.end(), '\r'), line.end());
        base64 += line;
    }
    if (base64.empty()) return {};
    DWORD derLen = 0;
    if (!CryptStringToBinaryA(base64.c_str(), (DWORD)base64.size(), CRYPT_STRING_BASE64, NULL, &derLen, NULL, NULL)) {
        ConsoleLogger::Instance().Log("CryptStringToBinaryA (length) failed: %lu", GetLastError());
        return {};
    }
    std::vector<uint8_t> der(derLen);
    if (!CryptStringToBinaryA(base64.c_str(), (DWORD)base64.size(), CRYPT_STRING_BASE64, der.data(), &derLen, NULL, NULL)) {
        ConsoleLogger::Instance().Log("CryptStringToBinaryA failed: %lu", GetLastError());
        return {};
    }
    der.resize(derLen);
    return der;
}

std::vector<uint8_t> GenerateRandomBytes(DWORD len) {
    BcryptAlgo rng;
    if (!rng.Open(BCRYPT_RNG_ALGORITHM)) return {};
    std::vector<uint8_t> buf(len);
    NTSTATUS st = BCryptGenRandom(rng.Get(), buf.data(), len, 0);
    if (st < 0) { ConsoleLogger::Instance().Log("BCryptGenRandom failed: %08x", st); return {}; }
    return buf;
}

std::string Base64Encode(const std::vector<uint8_t>& data) {
    DWORD len = 0;
    if (!CryptBinaryToStringA(data.data(), (DWORD)data.size(), CRYPT_STRING_BASE64, NULL, &len)) {
        ConsoleLogger::Instance().Log("CryptBinaryToStringA (length) failed: %lu", GetLastError());
        return {};
    }
    std::string out(len, '\0');
    if (!CryptBinaryToStringA(data.data(), (DWORD)data.size(), CRYPT_STRING_BASE64, &out[0], &len)) {
        ConsoleLogger::Instance().Log("CryptBinaryToStringA failed: %lu", GetLastError());
        return {};
    }
    // Normalize line breaks: CRYPT_STRING_BASE64 uses \r\n, PHP reference uses \n
    size_t pos = 0;
    while ((pos = out.find("\r\n", pos)) != std::string::npos) {
        out.erase(pos, 1);
    }
    // Remove trailing nulls
    while (!out.empty() && out.back() == '\0')
        out.pop_back();
    return out;
}

std::string Base64UrlDecodeToString(const std::string& b64url) {
    // Convert base64url alphabet (-_) to standard base64 (+/)
    std::string b64 = b64url;
    for (char& c : b64) {
        if (c == '-') c = '+';
        else if (c == '_') c = '/';
    }
    // Add '=' padding to reach a multiple-of-4 length
    switch (b64.size() % 4) {
        case 2: b64 += "=="; break;
        case 3: b64 += "=";  break;
        default: break;
    }
    DWORD outLen = 0;
    if (!CryptStringToBinaryA(b64.c_str(), (DWORD)b64.size(),
                               CRYPT_STRING_BASE64, NULL, &outLen, NULL, NULL))
        return {};
    std::string result(outLen, '\0');
    if (!CryptStringToBinaryA(b64.c_str(), (DWORD)b64.size(),
                               CRYPT_STRING_BASE64,
                               reinterpret_cast<BYTE*>(&result[0]),
                               &outLen, NULL, NULL))
        return {};
    result.resize(outLen);
    return result;
}

static uint8_t* DerEncodeLength(uint8_t* ptr, size_t len) {
    if (len < 128) {
        *ptr++ = (uint8_t)len;
    } else if (len < 256) {
        *ptr++ = 0x81;
        *ptr++ = (uint8_t)len;
    } else if (len < 65536) {
        *ptr++ = 0x82;
        *ptr++ = (uint8_t)(len >> 8);
        *ptr++ = (uint8_t)(len & 0xFF);
    } else {
        throw std::runtime_error("DER length too large");
    }
    return ptr;
}

static size_t DerLengthSize(size_t len) {
    if (len < 128) return 1;
    if (len < 256) return 2;
    return 3;
}

std::vector<uint8_t> BcryptPubKeyToSpiDer(const std::vector<uint8_t>& bcryptBlob) {
    if (bcryptBlob.size() < 24) return {};
    const uint8_t* blob = bcryptBlob.data();
    ULONG bitLen = *(const ULONG*)(blob + 4);
    ULONG cbPubExp = *(const ULONG*)(blob + 8);
    ULONG cbMod = *(const ULONG*)(blob + 12);
    const uint8_t* expBytes = blob + 24;
    const uint8_t* modBytes = blob + 24 + cbPubExp;
    size_t modBits = bitLen / 8;

    // Helper for TLV overhead: tag(1) + length_bytes
    auto tlvHeader = [](size_t dataLen) { return (size_t)(1 + DerLengthSize(dataLen)); };

    // INTEGER modulus
    size_t modLen = modBits;
    bool modAddZero = (modBytes[0] & 0x80) != 0;
    if (modAddZero) modLen++;
    size_t modIntLen = tlvHeader(modLen) + modLen;

    // INTEGER exponent: strip leading zeros, add zero if high bit set
    const uint8_t* expStart = expBytes;
    size_t expDataLen = cbPubExp;
    while (expDataLen > 1 && *expStart == 0) { expStart++; expDataLen--; }
    bool expAddZero = (expStart[0] & 0x80) != 0;
    if (expAddZero) { expDataLen++; expStart = expBytes; }
    size_t expIntLen = tlvHeader(expDataLen) + expDataLen;

    // RSAPublicKey SEQUENCE { INTEGER modulus, INTEGER exponent }
    size_t rsaInnerLen = modIntLen + expIntLen;
    size_t rsaSeqLen = tlvHeader(rsaInnerLen) + rsaInnerLen;

    // BIT STRING wrapping RSAPublicKey (1 unused bits byte)
    size_t bitStrInnerLen = 1 + rsaSeqLen;
    size_t bitStrTotalLen = tlvHeader(bitStrInnerLen) + bitStrInnerLen;

    // AlgorithmIdentifier SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }
    uint8_t rsaOid[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
    size_t oidTotalLen = tlvHeader(sizeof(rsaOid)) + sizeof(rsaOid); // tag+len+value
    size_t algoInnerLen = oidTotalLen + 2; // + NULL tag+len (0x05 0x00)
    size_t algoSeqLen = tlvHeader(algoInnerLen) + algoInnerLen;

    // SPKI SEQUENCE { AlgorithmIdentifier, BIT STRING }
    size_t spkiInnerLen = algoSeqLen + bitStrTotalLen;
    size_t spkiTotalLen = tlvHeader(spkiInnerLen) + spkiInnerLen;

    std::vector<uint8_t> der(spkiTotalLen);
    uint8_t* p = der.data();

    // Outer SPKI SEQUENCE
    *p++ = 0x30; p = DerEncodeLength(p, spkiInnerLen);
    // AlgorithmIdentifier
    *p++ = 0x30; p = DerEncodeLength(p, algoInnerLen);
    *p++ = 0x06; *p++ = (uint8_t)sizeof(rsaOid); memcpy(p, rsaOid, sizeof(rsaOid)); p += sizeof(rsaOid);
    *p++ = 0x05; *p++ = 0x00; // NULL
    // BIT STRING
    *p++ = 0x03; p = DerEncodeLength(p, bitStrInnerLen);
    *p++ = 0x00; // unused bits = 0
    // RSAPublicKey SEQUENCE
    *p++ = 0x30; p = DerEncodeLength(p, rsaInnerLen);
    // INTEGER modulus
    *p++ = 0x02;
    if (modAddZero) { p = DerEncodeLength(p, modBits + 1); *p++ = 0x00; memcpy(p, modBytes, modBits); p += modBits; }
    else { p = DerEncodeLength(p, modBits); memcpy(p, modBytes, modBits); p += modBits; }
    // INTEGER exponent
    *p++ = 0x02;
    if (expAddZero) { p = DerEncodeLength(p, cbPubExp + 1); *p++ = 0x00; memcpy(p, expBytes, cbPubExp); p += cbPubExp; }
    else { p = DerEncodeLength(p, expDataLen); memcpy(p, expStart, expDataLen); p += expDataLen; }

    der.resize(p - der.data());
    return der;
}

BCRYPT_KEY_HANDLE SpiDerToBcrypt(const std::vector<uint8_t>& der, BCRYPT_ALG_HANDLE hRsaAlgo) {
    // Parse DER SPKI with CryptDecodeObjectEx
    CERT_PUBLIC_KEY_INFO* info = NULL;
    DWORD infoLen = 0;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
                             der.data(), (DWORD)der.size(), CRYPT_DECODE_ALLOC_FLAG, NULL, &info, &infoLen)) {
        ConsoleLogger::Instance().Log("CryptDecodeObjectEx(X509_PUBLIC_KEY_INFO) failed: %lu", GetLastError());
        return NULL;
    }
    // Parse inner RSAPublicKey (SEQUENCE of two INTEGERs)
    const uint8_t* innerData = info->PublicKey.pbData;
    DWORD innerLen = info->PublicKey.cbData;
    // Use RSA_CSP_PUBLICKEYBLOB to get modulus and exponent
    RSAPUBKEY* rsaPub = NULL;
    DWORD rsaPubLen = 0;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, RSA_CSP_PUBLICKEYBLOB,
                             innerData, innerLen, CRYPT_DECODE_ALLOC_FLAG, NULL, &rsaPub, &rsaPubLen)) {
        ConsoleLogger::Instance().Log("CryptDecodeObjectEx(RSA_CSP_PUBLICKEYBLOB) failed: %lu", GetLastError());
        LocalFree(info);
        return NULL;
    }
    // rsaPub points to the PUBLICKEYSTRUC; RSAPUBKEY follows it
    PUBLICKEYSTRUC* pubStruc = (PUBLICKEYSTRUC*)rsaPub;
    RSAPUBKEY* rsaPubKey = (RSAPUBKEY*)((BYTE*)rsaPub + sizeof(PUBLICKEYSTRUC));
    // Modulus data follows RSAPUBKEY
    DWORD modBits = rsaPubKey->bitlen;
    DWORD cbMod = modBits / 8;
    const uint8_t* modulusData = (const uint8_t*)(rsaPubKey + 1);
    // Convert modulus: CryptoAPI gives little-endian, BCrypt needs big-endian
    std::vector<uint8_t> modBigEndian(cbMod);
    for (DWORD i = 0; i < cbMod; i++)
        modBigEndian[i] = modulusData[cbMod - 1 - i];
    // Convert exponent from DWORD to big-endian bytes
    DWORD pubexpVal = rsaPubKey->pubexp;
    uint8_t expBuf[4];
    DWORD expLen = 0;
    bool started = false;
    for (int i = 3; i >= 0; i--) {
        uint8_t b = (pubexpVal >> (i * 8)) & 0xFF;
        if (b || started) { expBuf[expLen++] = b; started = true; }
    }
    if (expLen == 0) { expBuf[0] = 0; expLen = 1; }
    // Build BCRYPT_RSAKEY_BLOB
    struct {
        ULONG magic;
        ULONG bitLen;
        ULONG cbPubExp;
        ULONG cbMod;
        ULONG cbPrime1;
        ULONG cbPrime2;
    } hdr;
    hdr.magic = 0x31415352; // BCRYPT_RSAPUBLIC_MAGIC
    hdr.bitLen = modBits;
    hdr.cbPubExp = expLen;
    hdr.cbMod = cbMod;
    hdr.cbPrime1 = 0;
    hdr.cbPrime2 = 0;
    std::vector<uint8_t> blob;
    blob.insert(blob.end(), (uint8_t*)&hdr, (uint8_t*)&hdr + sizeof(hdr));
    blob.insert(blob.end(), expBuf, expBuf + expLen);
    blob.insert(blob.end(), modBigEndian.begin(), modBigEndian.end());
    ConsoleLogger::Instance().Log("BCRYPT_RSAKEY_BLOB: magic=0x%08x, bitlen=%lu, exp=%lu bytes, mod=%lu bytes, total=%zu",
        hdr.magic, hdr.bitLen, hdr.cbPubExp, hdr.cbMod, blob.size());
    BCRYPT_KEY_HANDLE hKey = NULL;
    NTSTATUS st = BCryptImportKeyPair(hRsaAlgo, NULL, BCRYPT_PUBLIC_KEY_BLOB, &hKey, blob.data(), (DWORD)blob.size(), 0);
    if (st < 0) {
        ConsoleLogger::Instance().Log("BCryptImportKeyPair failed: %08x", st);
        ConsoleLogger::Instance().HexDump("blob", blob.data(), (std::min)(blob.size(), (size_t)64));
        LocalFree(info);
        LocalFree(rsaPub);
        return NULL;
    }
    LocalFree(info);
    LocalFree(rsaPub);
    return hKey;
}
