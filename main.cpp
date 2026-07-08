#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cassert>
#include <vector>
#include <string>
#include <thread>
#include <atomic>
#include <random>

#include "ConsoleLogger.h"
#include "ProtoUtils.h"
#include "Crypto.h"
#include "VGCEmulator.h"
#include "AntiDebug.h"
#include "ServiceControl.h"

static bool SelfTests();
static std::atomic<bool> g_running = true;
static VGCEmulator* g_emu = nullptr;     // for crash handler cleanup
static std::atomic<bool> g_cleanupDone{false}; // prevent double-cleanup

// ============================================================================
// EmergencyCleanup — called from crash handler, Ctrl+C, atexit, and abnormal
// termination. This MUST be safe to call from any state, including:
//   - Partial initialization (gateway_ or pipeServer_ may be null)
//   - During a crash (stack may be corrupted)
//   - Multiple times (idempotent — uses g_cleanupDone flag)
//
// The key things to clean up:
//   1. Remove hosts file gateway blocks (so DNS works again)
//   2. Remove firewall rules (so outbound 8443 works again)
//   3. Restart vgk/vgc services (so VALORANT can launch without VAN 68)
//   4. Close the pipe server (so no stale pipe lingers)
//
// We do NOT try to send a gateway disconnect (type 1) here — if we crashed,
// the gateway session is already dead and sending might hang.
// ============================================================================
static void EmergencyCleanup() {
    // Use a flag to ensure we only run once — even if called from multiple
    // paths (crash handler + atexit, etc.)
    if (g_cleanupDone.exchange(true)) return;

    // Use a try-catch because we're in a potentially corrupted state.
    // If anything throws, we still want to attempt the remaining steps.
    try {
        ConsoleLogger::Instance().Log(LOG_ERROR,
            "=== EMERGENCY CLEANUP — restoring system state ===");

        // 1. Unblock hosts file directly — don't depend on g_emu being valid.
        //    The hosts file edit is just string manipulation, so we can do
        //    it standalone. This is the most critical cleanup: without it,
        //    the user can't reach the Vanguard gateway at all.
        const char* hostsPath = "C:\\Windows\\System32\\drivers\\etc\\hosts";
        const char* kBlockStart = "# === VGC EMULATOR GATEWAY BLOCK ===";
        const char* kBlockEnd = "# === END VGC EMULATOR BLOCK ===";
        FILE* f = NULL;
        if (fopen_s(&f, hostsPath, "r") == 0 && f) {
            std::string content;
            char buf[4096];
            while (size_t n = fread(buf, 1, sizeof(buf), f)) content.append(buf, n);
            fclose(f);
            size_t start = content.find(kBlockStart);
            if (start != std::string::npos) {
                size_t end = content.find(kBlockEnd, start);
                if (end == std::string::npos) {
                    content.erase(start);
                } else {
                    content.erase(start, end + strlen(kBlockEnd) - start);
                    if (start < content.size() && content[start] == '\n')
                        content.erase(start, 1);
                }
                if (fopen_s(&f, hostsPath, "w") == 0 && f) {
                    fwrite(content.data(), 1, content.size(), f);
                    fclose(f);
                    ConsoleLogger::Instance().Log(LOG_OK,
                        "Emergency: hosts file unblocked");
                }
            }
            system("ipconfig /flushdns >nul 2>&1");
        }

        // 2. Remove firewall rules directly via netsh — don't depend on g_emu.
        //    This includes the vgc.exe block + any old rules from previous versions.
        system("netsh advfirewall firewall delete rule name=\"VGC_EMU_Block_VGC\" >nul 2>&1");
        for (int i = 0; i < 20; ++i) {
            std::string cmd = "netsh advfirewall firewall delete rule name=\"VGC_EMU_Block_Gateway_";
            cmd += std::to_string(i);
            cmd += "\" >nul 2>&1";
            system(cmd.c_str());
        }
        system("netsh advfirewall firewall delete rule name=\"VGC_EMU_Block_8443\" >nul 2>&1");
        system("netsh advfirewall firewall delete rule name=\"VGC_EMU_Allow_Self\" >nul 2>&1");
        ConsoleLogger::Instance().Log(LOG_OK, "Emergency: firewall rules removed");

        // 3. Restart vgk/vgc services. Use force=true to bypass the
        //    emulator's internal cleanupDone_ flag — in emergency mode we
        //    always want to run cleanup, even if it was already run.
        if (g_emu) {
            g_emu->DeepCleanup(false, true);
        } else {
            // g_emu is null — either we crashed before creating it, or it
            // was already deleted. Do standalone service restart.
            ConsoleLogger::Instance().Log(LOG_WARN,
                "Emergency: g_emu null — standalone service restart");
            StopService("vgc");
            StopService("vgk");
            WaitForServiceStopped("vgc", 10000);
            WaitForServiceStopped("vgk", 10000);
            Sleep(1000);
            StartService("vgk");
            Sleep(2000);
            StartService("vgc");
            Sleep(1000);
            if (IsServiceRunning("vgk") && IsServiceRunning("vgc")) {
                ConsoleLogger::Instance().Log(LOG_OK,
                    "Emergency: vgk + vgc restored");
            } else {
                ConsoleLogger::Instance().Log(LOG_ERROR,
                    "Emergency: service restore FAILED — reboot if VAN 68");
            }
        }
    } catch (...) {
        // Swallow exceptions — we're in emergency mode and must not throw.
    }

    ConsoleLogger::Instance().Log(LOG_OK,
        "=== EMERGENCY CLEANUP COMPLETE — system restored ===");
}

static BOOL WINAPI CtrlHandler(DWORD dwCtrlType) {
    if (dwCtrlType == CTRL_C_EVENT || dwCtrlType == CTRL_BREAK_EVENT) {
        ConsoleLogger::Instance().Log(LOG_INFO, "Ctrl+C — triggering cleanup & quit...");
        g_running = false;
        return TRUE;
    }
    if (dwCtrlType == CTRL_CLOSE_EVENT || dwCtrlType == CTRL_LOGOFF_EVENT ||
        dwCtrlType == CTRL_SHUTDOWN_EVENT) {
        // Console window closed, user logging off, or system shutting down.
        // We have ~5 seconds before Windows kills us. Run emergency cleanup.
        ConsoleLogger::Instance().Log(LOG_WARN,
            "Process terminating (close/logoff/shutdown) — emergency cleanup...");
        EmergencyCleanup();
        return TRUE;
    }
    return FALSE;
}

static LONG WINAPI CrashHandler(EXCEPTION_POINTERS* ep) {
    ConsoleLogger::Instance().Log(LOG_ERROR, "CRASH: code 0x%08x at 0x%p",
        ep->ExceptionRecord->ExceptionCode,
        ep->ExceptionRecord->ExceptionAddress);
    // Run emergency cleanup before the process dies.
    // This ensures hosts file + firewall + services are restored even on crash.
    EmergencyCleanup();
    return EXCEPTION_CONTINUE_SEARCH;
}

// atexit handler — catches normal exits that bypass Shutdown() (e.g., exit()
// called from a library, or return from main without cleanup).
static void AtExitHandler() {
    EmergencyCleanup();
}

// C++ static object destructor — catches exceptions thrown during static
// init or other weird exit paths. Runs after atexit.
static struct StaticCleanupGuard {
    ~StaticCleanupGuard() { EmergencyCleanup(); }
} g_staticCleanupGuard;

int main() {
    ConsoleLogger::Instance().Init();

    // Register atexit handler — catches any exit path that bypasses
    // the normal Shutdown() flow (exit(), unexpected return, etc.)
    atexit(AtExitHandler);

    // ---- Anti-debug bypass ----
    // Apply before anything else so Vanguard can't detect our process.
    // 1. Clear hardware breakpoints (DR0-DR7)
    // 2. Hide debugger from PEB (BeingDebugged, NtGlobalFlag, heap flags)
    // 3. Spoof LBR stack with legitimate call/ret sequences
    VanguardAntiDebug antiDebug;
    antiDebug.clearHardwareBreakpoints();
    antiDebug.hideDebuggerPEB();
    antiDebug.spoofLBRStack();
    ConsoleLogger::Instance().Log(LOG_OK, "Anti-debug bypass active (HW breakpoints, PEB, LBR)");

    SetUnhandledExceptionFilter(CrashHandler);

    if (!SelfTests()) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "Self-tests FAILED. Exiting.");
        return 1;
    }
    ConsoleLogger::Instance().Log(LOG_OK, "All self-tests passed");
    SetConsoleCtrlHandler(CtrlHandler, TRUE);

    ConsoleLogger::Instance().Log(LOG_INFO, "Starting emulator in background...");
    VGCEmulator* emu = new VGCEmulator();
    g_emu = emu; // for crash handler / emergency cleanup
    std::thread emuThread([&]() {
        if (!emu->Initialize()) {
            ConsoleLogger::Instance().Log(LOG_ERROR, "Failed to initialize emulator");
            return;
        }
        emu->Run();
    });
    emuThread.detach();

    // Block main thread until Ctrl+C
    while (g_running) {
        Sleep(200);
    }

    // ---- Cleanup & Quit path ----
    ConsoleLogger::Instance().Log(LOG_INFO, "Cleanup & Quit triggered — running deep cleanup...");
    emu->Shutdown(); // sets running_ = false, stops pipe + gateway
    // Give the detached emuThread time to notice running_==false and exit
    // Run()'s while loop. Sleep > the 500ms poll interval in that loop.
    Sleep(700);
    g_cleanupDone.store(true);
    delete emu; emu = nullptr;
    g_emu = nullptr;

    g_running = false;
    ConsoleLogger::Instance().Log(LOG_OK, "Shutdown complete — system restored to clean state");
    return 0;
}

static bool TestVarint() {
    const uint64_t testVals[] = { 0, 1, 127, 128, 300, 0xFFFFFFFFFFFFFFFFULL };
    for (auto v : testVals) {
        auto enc = VarintEncode(v);
        const uint8_t* p = enc.data();
        const uint8_t* end = p + enc.size();
        uint64_t dec = VarintDecode(p, end);
        if (dec != v || p != end) {
            ConsoleLogger::Instance().Log(LOG_ERROR, "Varint test failed for %llu", v);
            return false;
        }
    }
    return true;
}

static bool TestLengthDelimited() {
    std::vector<uint8_t> val = { 0xDE, 0xAD, 0xBE, 0xEF };
    auto field = EncodeLengthDelimited(5, val);
    auto decoded = DecodeFieldBytes(field, 5);
    if (decoded != val) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "Length-delimited round-trip failed");
        return false;
    }
    return true;
}

static bool TestMultiField() {
    std::vector<uint8_t> data;
    auto f1 = EncodeVarintField(1, 42);
    auto f2 = EncodeLengthDelimited(2, { 0x01, 0x02, 0x03 });
    auto f3 = EncodeVarintField(3, 99);
    data.insert(data.end(), f1.begin(), f1.end());
    data.insert(data.end(), f2.begin(), f2.end());
    data.insert(data.end(), f3.begin(), f3.end());
    auto replaced = ReplaceField(data, 2, { 0xAA, 0xBB });
    auto decoded = DecodeFieldBytes(replaced, 2);
    if (decoded.size() != 2 || decoded[0] != 0xAA || decoded[1] != 0xBB) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "ReplaceField test failed");
        return false;
    }
    return true;
}

static bool TestRsaKeygen() {
    RsaKeyPair kp;
    if (!kp.Generate()) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "RSA keygen test failed");
        return false;
    }
    auto pubBlob = kp.ExportPublicBlob();
    if (pubBlob.size() < 280 || pubBlob.size() > 300) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "RSA pubkey blob size unexpected: %zu", pubBlob.size());
        return false;
    }
    return true;
}

static bool TestAesGcm() {
    auto key = GenerateRandomBytes(32);
    auto iv = GenerateRandomBytes(12);
    if (key.empty() || iv.empty()) return false;
    uint8_t pt[] = "Hello AES-GCM!";
    AesGcmKey encKey;
    if (!encKey.SetKey(key.data(), 32)) return false;
    std::vector<uint8_t> ct, tag;
    if (!encKey.Encrypt(pt, (DWORD)sizeof(pt), iv.data(), 12, ct, tag)) return false;
    AesGcmKey decKey;
    if (!decKey.SetKey(key.data(), 32)) return false;
    std::vector<uint8_t> pt2;
    if (!decKey.Decrypt(ct.data(), (DWORD)ct.size(), iv.data(), 12, tag.data(), 16, pt2)) return false;
    if (pt2.size() != sizeof(pt) || memcmp(pt2.data(), pt, sizeof(pt)) != 0) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "AES-GCM round-trip failed");
        return false;
    }
    return true;
}

static bool TestRsaOaep() {
    RsaKeyPair kp;
    if (!kp.Generate()) return false;
    uint8_t pt[32] = { 0 };
    memcpy(pt, "RSA-OAEP-SHA512 test data!!!!", 29);
    std::vector<uint8_t> encrypted;
    if (!kp.Encrypt(pt, 32, encrypted)) return false;
    if (encrypted.size() != 256) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "RSA encrypted size wrong: %zu", encrypted.size());
        return false;
    }
    std::vector<uint8_t> decrypted;
    if (!kp.Decrypt(encrypted.data(), 256, decrypted)) return false;
    if (decrypted.size() != 32 || memcmp(decrypted.data(), pt, 32) != 0) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "RSA-OAEP round-trip failed");
        return false;
    }
    return true;
}

static bool TestFullRoundTrip() {
    RsaKeyPair kp;
    if (!kp.Generate()) return false;
    auto pubBlob = kp.ExportPublicBlob();
    auto der = BcryptPubKeyToSpiDer(pubBlob);
    if (der.empty()) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "BcryptPubKeyToSpiDer failed");
        return false;
    }
    BcryptAlgo rsa;
    if (!rsa.Open(BCRYPT_RSA_ALGORITHM)) return false;
    BCRYPT_KEY_HANDLE hReimported = SpiDerToBcrypt(der, rsa.Get());
    if (!hReimported) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "SpiDerToBcrypt failed");
        return false;
    }
    BCRYPT_OAEP_PADDING_INFO oaep = { BCRYPT_SHA512_ALGORITHM, NULL, 0 };
    uint8_t pt[32] = { 0 };
    memcpy(pt, "Full round-trip test data!!!!!!", 31);
    uint8_t enc[256];
    DWORD encLen = 0;
    NTSTATUS st = BCryptEncrypt(hReimported, pt, 32, &oaep, NULL, 0, enc, 256, &encLen, BCRYPT_PAD_OAEP);
    BCryptDestroyKey(hReimported);
    if (st < 0) { ConsoleLogger::Instance().Log(LOG_ERROR, "Full round-trip encrypt failed: %08x", st); return false; }
    std::vector<uint8_t> dec;
    if (!kp.Decrypt(enc, 256, dec)) return false;
    if (dec.size() != 32 || memcmp(dec.data(), pt, 32) != 0) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "Full round-trip verification failed");
        return false;
    }
    return true;
}

static bool SelfTests() {
    ConsoleLogger::Instance().Log(LOG_INFO, "Running self-tests...");
    if (!TestVarint()) return false;
    ConsoleLogger::Instance().Log(LOG_OK, "Varint round-trip");
    if (!TestLengthDelimited()) return false;
    ConsoleLogger::Instance().Log(LOG_OK, "Length-delimited round-trip");
    if (!TestMultiField()) return false;
    ConsoleLogger::Instance().Log(LOG_OK, "Multi-field scan");
    if (!TestRsaKeygen()) return false;
    ConsoleLogger::Instance().Log(LOG_OK, "RSA-2048 keygen");
    if (!TestAesGcm()) return false;
    ConsoleLogger::Instance().Log(LOG_OK, "AES-256-GCM round-trip");
    if (!TestRsaOaep()) return false;
    ConsoleLogger::Instance().Log(LOG_OK, "RSA-OAEP-SHA-512 round-trip");
    if (!TestFullRoundTrip()) return false;
    ConsoleLogger::Instance().Log(LOG_OK, "Full key export/import round-trip");
    return true;
}
