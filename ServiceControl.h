#pragma once

bool StopService(const char* serviceName);
bool StartService(const char* serviceName);
bool IsServiceRunning(const char* serviceName);
bool IsProcessRunning(const char* processName);

// Poll QueryServiceStatus until SERVICE_STOPPED or timeout.
// Returns true if the service is confirmed stopped within timeoutMs.
// Returns true immediately if the service handle can't be opened (already gone).
bool WaitForServiceStopped(const char* serviceName, int timeoutMs = 5000);
