#pragma once
#include <windows.h>
#include <atomic>
#include "PipeSession.h"

class GatewayClient;

class PipeServer {
public:
    PipeServer(GatewayClient* gateway);
    ~PipeServer();
    bool Start();
    void Stop();
    HANDLE GetStopEvent() const { return stopEvent_; }
private:
    static DWORD WINAPI AcceptLoop(LPVOID param);
    static DWORD WINAPI KeepaliveLoop(LPVOID param);

    GatewayClient* gateway_;
    SessionState session_;
    HANDLE stopEvent_ = NULL;
    HANDLE thread_ = NULL;
    HANDLE keepaliveThread_ = NULL;
    bool running_ = false;
};
