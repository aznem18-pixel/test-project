#pragma once
#include "Crypto.h"
#include <windows.h>
#include <bcrypt.h>

class PipeServer;
class GatewayClient;

class VGCEmulator {
public:
    VGCEmulator();
    ~VGCEmulator();
    bool Initialize();
    void Run();
    void Shutdown();
    // Deep cleanup — restores the system to a clean state so VALORANT can
    // launch normally WITHOUT the emulator. Called on shutdown and when
    // VALORANT exits. This is CRITICAL: without this, vgk/vgc services are
    // left stopped and the next VALORANT launch gets VAN 68.
    //
    // NOTE: This does NOT close the pipe server. The pipe stays open so the
    // emulator can handle a new VALORANT session without restarting.
    // If closePipe is true, the pipe server is stopped (used on full shutdown).
    void DeepCleanup(bool closePipe = false, bool force = false);
    // Block Vanguard gateway IPs via Windows Firewall. Blocks outbound traffic
    // from vgc.exe so vgk.sys cannot report real HWID/hardware fingerprints.
    // Returns true if rules were added successfully.
    bool BlockGatewayFirewall();
    // Remove the firewall rules added by BlockGatewayFirewall.
    bool UnblockGatewayFirewall();
private:
    bool InitCrypto();

    BcryptAlgo hRsaAlgo_;
    BcryptAlgo hAesAlgo_;
    BcryptAlgo hSha512Algo_;
    BcryptAlgo hRngAlgo_;
    RsaKeyPair ephemeralKey_;
    GatewayClient* gateway_ = nullptr;
    PipeServer* pipeServer_ = nullptr;
    bool running_ = false;
    bool cleanupDone_ = false; // prevent double-cleanup
};
