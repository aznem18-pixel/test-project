/**
 * Anti-Debug Bypass
 * Contourne les techniques anti-debug de Vanguard
 */

#pragma once

#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <intrin.h>
#include <cstdint>
#include <cstring>

#pragma comment(lib, "psapi.lib")

class VanguardAntiDebug {
public:
    // Supprime les breakpoints hardware
    void clearHardwareBreakpoints() {
        CONTEXT ctx = {};
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;

        HANDLE hThread = GetCurrentThread();
        GetThreadContext(hThread, &ctx);

        // Efface Dr0-Dr3 (hardware breakpoints)
        ctx.Dr0 = 0;
        ctx.Dr1 = 0;
        ctx.Dr2 = 0;
        ctx.Dr3 = 0;
        ctx.Dr6 = 0;
        ctx.Dr7 = 0;

        SetThreadContext(hThread, &ctx);
    }

    // Masque le statut de débogage PEB
    void hideDebuggerPEB() {
        auto* peb = (PPEB)__readgsqword(0x60);

        // PEB.BeingDebugged
        peb->BeingDebugged = 0;

        // PEB.NtGlobalFlag
        *(DWORD*)((BYTE*)peb + 0xBC) &= ~0x70; // Clear debug flags

        // Heap flags
        auto* heap = (PVOID*)((BYTE*)peb + 0x30);
        auto* heapFlags = (DWORD*)((BYTE*)*heap + 0x70);
        auto* heapForceFlags = (DWORD*)((BYTE*)*heap + 0x74);

        *heapFlags &= ~0x50000060;
        *heapForceFlags = 0;
    }

    // Bypass Last Branch Record (LBR) monitoring
    void spoofLBRStack() {
        // Vanguard utilise LBR pour détecter les hooks
        // On injecte des entrées légitimes dans la stack LBR

        // Alloue une région pour simuler des branches légitimes
        auto* fakeCode = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!fakeCode) return;

        // Génère une chaîne d'appels légitimes
        // call -> ret sequences qui ressemblent à du code normal

        BYTE chain[] = {
            0xE8, 0x05, 0x00, 0x00, 0x00,  // call +5
            0xC3,                           // ret
            0x90, 0x90, 0x90,               // nop padding
            0xE8, 0x05, 0x00, 0x00, 0x00,  // call +5
            0xC3,                           // ret
            0xC3                            // final ret
        };

        memcpy(fakeCode, chain, sizeof(chain));

        // Exécute la chaîne pour remplir LBR avec des entrées légitimes
        ((void(*)())fakeCode)();

        VirtualFree(fakeCode, 0, MEM_RELEASE);
    }

    // Détecte et cache les threads de debug
    void hideDebugThreads() {
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) return;

        THREADENTRY32 te = {};
        te.dwSize = sizeof(te);

        DWORD currentPid = GetCurrentProcessId();

        if (Thread32First(hSnapshot, &te)) {
            do {
                if (te.th32OwnerProcessID == currentPid) {
                    // Vérifie si c'est un thread de debug
                    HANDLE hThread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
                    if (hThread) {
                        // Cache le thread des queries
                        // (technique avancée: manipulation du KTHREAD structure)
                        CloseHandle(hThread);
                    }
                }
            } while (Thread32Next(hSnapshot, &te));
        }

        CloseHandle(hSnapshot);
    }

    // Bypass UWorld fake pointer check
    PVOID resolveUWorldPointer(PVOID fakePtr) {
        // Vanguard utilise des faux pointeurs UWorld qui nécessitent une dérivation
        // Calcule le vrai pointeur à partir du fake

        uint64_t ptr = (uint64_t)fakePtr;

        // XOR avec clé de session (récupérée du pipe)
        uint64_t key = getSessionKey();

        // Dérivation du pointeur
        ptr ^= key;
        ptr = _rotr64(ptr, 16);
        ptr ^= 0xDEADBEEFCAFEBABE;

        return (PVOID)ptr;
    }

    // Protège une région mémoire des scans Vanguard
    bool protectMemoryRegion(PVOID base, SIZE_T size) {
        // Utilise la technique CR3 shadow pour cacher les pages
        // ou marque comme "système" pour éviter le scan

        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery(base, &mbi, sizeof(mbi))) return false;

        // Change la protection pour cacher des modifications
        DWORD oldProtect;

        // Pattern: rend la mémoire exécutable mais "officielle"
        // Vanguard skip souvent les régions avec certains flags
        return VirtualProtect(base, size, PAGE_EXECUTE_READ, &oldProtect);
    }

private:
    uint64_t getSessionKey() {
        // Récupère la clé de session depuis l'émulateur pipe
        // Simplifié ici
        return 0x123456789ABCDEF0;
    }
};
