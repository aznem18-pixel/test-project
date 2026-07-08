#include "VGCEmulator.h"
#include "GatewayClient.h"
#include "PipeServer.h"
#include "ServiceControl.h"
#include "ConsoleLogger.h"
#include <cstdio>
#include <cstring>
#include <vector>
#include <string>

VGCEmulator::VGCEmulator() {}
VGCEmulator::~VGCEmulator() { Shutdown(); }

bool VGCEmulator::InitCrypto() {
    if (!hRsaAlgo_.Open(BCRYPT_RSA_ALGORITHM)) return false;
    if (!hAesAlgo_.Open(BCRYPT_AES_ALGORITHM)) return false;
    if (!hSha512Algo_.Open(BCRYPT_SHA512_ALGORITHM)) return false;
    if (!hRngAlgo_.Open(BCRYPT_RNG_ALGORITHM)) return false;
    return true;
}

bool VGCEmulator::Initialize() {
    ConsoleLogger::Instance().Log(LOG_INFO, "Initializing VGC Emulator...");
    if (!InitCrypto()) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "Crypto initialization failed");
        return false;
    }
    ConsoleLogger::Instance().Log(LOG_OK, "Cryptographic providers initialized");
    if (!ephemeralKey_.Generate()) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "RSA keypair generation failed");
        return false;
    }
    ConsoleLogger::Instance().Log(LOG_OK, "Ephemeral RSA-2048 keypair generated");
    gateway_ = new GatewayClient();
    if (!gateway_->Init(ephemeralKey_.hKey, ephemeralKey_.hKey)) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "Gateway client initialization failed");
        return false;
    }
    ConsoleLogger::Instance().Log(LOG_OK, "Gateway client initialized");

    // =========================================================================
    // TIMING CHAIN — the order here is CRITICAL.
    //
    // 1. Kill RiotClientServices (prevents interference).
    //
    // 2. Stop VGC FIRST, then VGK. (Stop order is REVERSE of start order.)
    //    Stopping VGK while VGC is running causes VGK to hang in stop-pending.
    //
    // 3. Start VGK ONLY (kernel driver). VGC stays STOPPED.
    //    - VGK provides the kernel-level Vanguard check VALORANT needs.
    //    - VGC is NOT needed — our pipe replaces it.
    //    - If VGC runs alongside our pipe, VGC crashes (pipe name conflict)
    //      and VALORANT gets VAN 68.
    //
    // 4. Create our named pipe. Since VGC is stopped, our pipe is the ONLY
    //    instance. VALORANT connects to us — no race, no conflict.
    //
    // 5. Launch VALORANT. It sees VGK loaded + pipe responds → no VAN 68.
    //
    // VGC stays stopped throughout the session. VGK stays running.
    // DeepCleanup restarts both when VALORANT closes.
    // =========================================================================

    // Step 1: Kill RiotClientServices
    ConsoleLogger::Instance().Log(LOG_INFO, "Terminating RiotClientServices...");
    system("taskkill /f /im RiotClientServices.exe >nul 2>&1");
    Sleep(500);

    // Step 2: Stop VGC FIRST, then VGK (reverse of start order).
    // Stopping VGK while VGC is still running causes VGK to hang in
    // stop-pending state because VGC holds handles into the kernel driver.
    ConsoleLogger::Instance().Log(LOG_INFO, "Stopping VGC (user-mode service)...");
    StopService("vgc");
    WaitForServiceStopped("vgc", 10000);
    Sleep(500);

    ConsoleLogger::Instance().Log(LOG_INFO, "Stopping VGK (kernel driver)...");
    StopService("vgk");
    WaitForServiceStopped("vgk", 15000); // kernel driver needs longer to unload
    Sleep(2000); // extra buffer for kernel driver to fully unload

    // Step 3: Start VGK ONLY. VGC stays stopped — our pipe replaces it.
    ConsoleLogger::Instance().Log(LOG_INFO, "Starting VGK (kernel driver only)...");
    StartService("vgk");
    Sleep(3000);
    if (!IsServiceRunning("vgk")) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "VGK failed to start — cannot continue");
        return false;
    }
    ConsoleLogger::Instance().Log(LOG_OK, "VGK running (VGC stays stopped — our pipe replaces it)");

    // Step 4: Create our named pipe. VGC is stopped, so our pipe is the
    // ONLY instance with this name. VALORANT will connect to us.
    ConsoleLogger::Instance().Log(LOG_INFO, "Establishing pipe (sole instance)...");
    pipeServer_ = new PipeServer(gateway_);
    if (!pipeServer_->Start()) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "Pipe server failed to start");
        return false;
    }
    ConsoleLogger::Instance().Log(LOG_OK, "Pipe active — sole instance, no VGC conflict");

    running_ = true;

    // Step 6: Launch Riot Client + VALORANT
    ConsoleLogger::Instance().Log(LOG_INFO, "Launching Riot Client...");
    system("start \"\" \"C:\\Riot Games\\Riot Client\\RiotClientServices.exe\" >nul 2>&1");
    Sleep(3000);
    ConsoleLogger::Instance().Log(LOG_INFO, "Launching VALORANT...");
    system("start \"\" \"C:\\Riot Games\\Riot Client\\RiotClientServices.exe\" --launch-product=valorant --launch-patchline=live >nul 2>&1");
    ConsoleLogger::Instance().Log(LOG_OK, "Awaiting connection...");
    ConsoleLogger::Instance().Log(LOG_INFO, "Press Ctrl+C to exit");
    return true;
}

void VGCEmulator::Run() {
    bool found = false;
    bool valorantWasRunning = false;
    while (running_) {
        bool valorantRunning = IsProcessRunning("VALORANT-Win64-Shipping.exe");
        if (valorantRunning) {
            if (!found) {
                ConsoleLogger::Instance().Log(LOG_OK, "VALORANT process detected");
                found = true;
                // Reset cleanup flag so cleanup runs again when VALORANT closes.
                cleanupDone_ = false;
            }
            valorantWasRunning = true;
        } else {
            found = false;
            // If VALORANT was running and now isn't, it closed.
            // Trigger deep cleanup so the system is restored to a clean state.
            // This prevents VAN 68 on the next VALORANT launch without the emulator.
            if (valorantWasRunning) {
                ConsoleLogger::Instance().Log(LOG_OK, "VALORANT closed — triggering deep cleanup");
                valorantWasRunning = false;
                DeepCleanup();
                // After cleanup, keep the emulator running so the user can
                // relaunch VALORANT if they want. The pipe server is still
                // up (DeepCleanup doesn't close it — only Shutdown does).
            }
        }
        Sleep(500);
    }
}

void VGCEmulator::DeepCleanup(bool closePipe, bool force) {
    // =========================================================================
    // DEEP CLEANUP — restores the system to a clean state.
    //
    // This is CRITICAL for preventing VAN 68. When the emulator runs, it:
    //   1. Blocks gateway domains in hosts file
    //   2. Stops vgk and vgc services
    //   3. Creates a named pipe that hijacks VALORANT's connection
    //   4. Restarts vgk and vgc (so they run alongside our pipe hijack)
    //
    // Deep cleanup does:
    //   1. Unblock gateway domains (restore hosts file)
    //   2. Kill RiotClientServices (forces a clean restart on next launch)
    //   3. Stop vgc and vgk services
    //   4. Wait for them to fully stop
    //   5. Start vgc and vgk services (restore to default running state)
    //   6. If closePipe: stop the pipe server so no stale pipe lingers
    // =========================================================================
    if (cleanupDone_ && !force) return; // prevent double-cleanup (unless forced)

    ConsoleLogger::Instance().Log(LOG_INFO, "=== DEEP CLEANUP START ===");

    // 0. Remove firewall rules so vgk/vgc can communicate normally after restart.
    ConsoleLogger::Instance().Log(LOG_INFO, "Cleanup: removing firewall rules...");
    UnblockGatewayFirewall();

    // 0b. If requested, stop the pipe server FIRST so no stale pipe instance
    //    lingers.
    if (closePipe && pipeServer_) {
        ConsoleLogger::Instance().Log(LOG_INFO, "Cleanup: stopping pipe server...");
        pipeServer_->Stop();
    }

    // 1. Kill RiotClientServices — forces a clean restart on next launch.
    ConsoleLogger::Instance().Log(LOG_INFO, "Cleanup: killing RiotClientServices...");
    system("taskkill /f /im RiotClientServices.exe >nul 2>&1");
    Sleep(500);

    // 2. Stop VGC FIRST, then VGK (reverse of start order).
    // Stopping VGK while VGC is running causes VGK to hang in stop-pending.
    ConsoleLogger::Instance().Log(LOG_INFO, "Cleanup: stopping VGC...");
    StopService("vgc");
    WaitForServiceStopped("vgc", 10000);
    Sleep(500);

    ConsoleLogger::Instance().Log(LOG_INFO, "Cleanup: stopping VGK...");
    StopService("vgk");
    WaitForServiceStopped("vgk", 15000);
    Sleep(2000); // extra buffer for kernel driver unload

    // 3. Start vgk FIRST (kernel driver must load before vgc user-mode service).
    ConsoleLogger::Instance().Log(LOG_INFO, "Cleanup: starting VGK...");
    StartService("vgk");
    Sleep(3000);

    // 4. Start vgc.
    ConsoleLogger::Instance().Log(LOG_INFO, "Cleanup: starting VGC...");
    StartService("vgc");
    Sleep(2000);

    // 6. Verify both services are running.
    bool vgkRunning = IsServiceRunning("vgk");
    bool vgcRunning = IsServiceRunning("vgc");
    if (vgkRunning && vgcRunning) {
        ConsoleLogger::Instance().Log(LOG_OK, "Cleanup: vgk + vgc restored to running state");
    } else {
        ConsoleLogger::Instance().Log(LOG_ERROR,
            "Cleanup: service restore FAILED (vgk=%s, vgc=%s). "
            "Manual restart may be required — reboot if VALORANT gives VAN 68.",
            vgkRunning ? "running" : "STOPPED",
            vgcRunning ? "running" : "STOPPED");
    }

    ConsoleLogger::Instance().Log(LOG_OK, "=== DEEP CLEANUP COMPLETE ===");
    cleanupDone_ = true;
}

bool VGCEmulator::BlockGatewayFirewall() {
    // Block vgk.sys and vgc.exe from reaching the Vanguard gateway.
    //
    // APPROACH: Block by APPLICATION, not by port. We add outbound block
    // rules for vgc.exe specifically. This way our emulator is never
    // affected — only vgc.exe is blocked.
    //
    // Why not block port 8443 globally? Because Windows Firewall outbound
    // rules process BLOCK rules with higher priority than ALLOW rules
    // (opposite of inbound). So "allow our exe + block all" doesn't work
    // for outbound — the block catches everything.
    //
    // vgk.sys is a kernel driver — it doesn't show up as a user-mode app,
    // so we can't block it via "program=" rules. But vgk.sys sends its
    // HWID reports THROUGH vgc.exe (the user-mode service), so blocking
    // vgc.exe effectively blocks vgk.sys's communication too.

    const char* vgcPaths[] = {
        "C:\\Program Files\\Riot Vanguard\\vgc.exe",
        "C:\\Program Files (x86)\\Riot Vanguard\\vgc.exe",
        NULL
    };

    int added = 0;
    for (const char** p = vgcPaths; *p; ++p) {
        // Check if the file exists before adding a rule for it
        DWORD attr = GetFileAttributesA(*p);
        if (attr == INVALID_FILE_ATTRIBUTES) continue;

        std::string cmd = "netsh advfirewall firewall add rule name=\"VGC_EMU_Block_VGC\" "
               "dir=out action=block program=\"";
        cmd += *p;
        cmd += "\" >nul 2>&1";
        if (system(cmd.c_str()) == 0) {
            ++added;
            ConsoleLogger::Instance().Log(LOG_INFO,
                "Firewall: blocked %s", *p);
        }
    }

    if (added > 0) {
        ConsoleLogger::Instance().Log(LOG_OK,
            "Firewall: blocked vgc.exe outbound (%d rules) — vgk.sys HWID reports blocked",
            added);
    } else {
        ConsoleLogger::Instance().Log(LOG_WARN,
            "Firewall: vgc.exe not found — no rules added");
    }
    return added > 0;
}

bool VGCEmulator::UnblockGatewayFirewall() {
    // Remove the vgc.exe block rule.
    int removed = 0;
    if (system("netsh advfirewall firewall delete rule name=\"VGC_EMU_Block_VGC\" >nul 2>&1") == 0) {
        ++removed;
    }
    // Also clean up any old rules from previous versions
    for (int i = 0; i < 20; ++i) {
        std::string cmd = "netsh advfirewall firewall delete rule name=\"VGC_EMU_Block_Gateway_";
        cmd += std::to_string(i);
        cmd += "\" >nul 2>&1";
        system(cmd.c_str());
    }
    system("netsh advfirewall firewall delete rule name=\"VGC_EMU_Block_8443\" >nul 2>&1");
    system("netsh advfirewall firewall delete rule name=\"VGC_EMU_Allow_Self\" >nul 2>&1");

    if (removed > 0) {
        ConsoleLogger::Instance().Log(LOG_OK,
            "Firewall: removed vgc.exe block rule (+ old rules cleaned up)");
    }
    return true;
}

void VGCEmulator::Shutdown() {
    running_ = false;
    ConsoleLogger::Instance().Log(LOG_INFO, "Shutting down...");

    // Only run deep cleanup if it hasn't been done already.
    // If VALORANT closed and DeepCleanup ran (via the Run() loop's
    // VALORANT-exit detection), we don't need to run it again here.
    // Just close the pipe server and gateway.
    if (!cleanupDone_) {
        ConsoleLogger::Instance().Log(LOG_INFO, "Running deep cleanup (first time)...");
        DeepCleanup(true);
    } else {
        ConsoleLogger::Instance().Log(LOG_INFO, "Deep cleanup already done — just closing pipe + gateway");
        // Still need to stop the pipe and close the gateway
        if (pipeServer_) {
            pipeServer_->Stop();
        }
    }

    // Close the pipe server and gateway.
    // pipeServer_ destructor calls Stop() which closes all pipe handles.
    delete pipeServer_; pipeServer_ = nullptr;
    delete gateway_; gateway_ = nullptr;
}
