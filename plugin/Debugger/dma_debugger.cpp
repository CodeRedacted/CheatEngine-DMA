// plugin/Debugger/dma_debugger.cpp
//
// ptOnDebugEvent (PluginType=2) callback implementation.
//
// For every debug event CE sees, we receive an LPDEBUG_EVENT. We:
//   * keep a small piece of state (whether the plugin has observed a
//     target-process creation / exit) so the rest of the plugin code
//     can ask "are we being debugged?" via DMADebugger::IsAttached();
//   * print a one-line summary to stdout — the plugin already calls
//     AllocConsole() in DllMain so this lands in the same console
//     where DMA read/write logs appear;
//   * on EXCEPTION_DEBUG_EVENT (breakpoint), do a DMA Read of 16 bytes
//     at the exception address — gives an instant "what instruction
//     did we land on?" fingerprint when CE's built-in windows debugger
//     fires (e.g. user set a BP through CE's Address List).
//
// We deliberately return 0 from the callback so CE forwards the event
// to its other plugin handlers — we are observers, not stoppers.
#include <windows.h>
#include <cstdio>

#include "CheatEngine/cepluginsdk.h"
#include <DMALibrary/Memory/Memory.h>
#include "dma_debugger.h"

extern ExportedFunctions Exported;
extern Memory mem;

namespace DMADebugger
{
    // Tracked locally; we don't export these because no other module
    // needs them yet. Keeps the symbol surface small.
    static volatile BOOL  g_Attached = FALSE;
    static volatile DWORD g_AttachedPid = 0;

    BOOL IsAttached()           { return g_Attached; }
    DWORD AttachedPid()         { return g_AttachedPid; }

    int __stdcall OnDebugEvent(LPDEBUG_EVENT de)
    {
        if (!de) return 0;

        switch (de->dwDebugEventCode)
        {
        case CREATE_PROCESS_DEBUG_EVENT:
            g_Attached = TRUE;
            g_AttachedPid = de->dwProcessId;
            printf("[DMA-DBG] CREATE_PROCESS pid=%lu tid=%lu base=0x%p\n",
                   de->dwProcessId, de->dwThreadId,
                   de->u.CreateProcessInfo.lpBaseOfImage);
            break;

        case EXIT_PROCESS_DEBUG_EVENT:
            printf("[DMA-DBG] EXIT_PROCESS pid=%lu code=0x%lx\n",
                   de->dwProcessId, de->u.ExitProcess.dwExitCode);
            if ((DWORD)de->dwProcessId == g_AttachedPid)
            {
                g_Attached = FALSE;
                g_AttachedPid = 0;
            }
            break;

        case CREATE_THREAD_DEBUG_EVENT:
            printf("[DMA-DBG] CREATE_THREAD pid=%lu tid=%lu start=0x%p\n",
                   de->dwProcessId, de->dwThreadId,
                   de->u.CreateThread.lpStartAddress);
            break;

        case EXIT_THREAD_DEBUG_EVENT:
            printf("[DMA-DBG] EXIT_THREAD  pid=%lu tid=%lu code=0x%lx\n",
                   de->dwProcessId, de->dwThreadId,
                   de->u.ExitThread.dwExitCode);
            break;

        case LOAD_DLL_DEBUG_EVENT:
            printf("[DMA-DBG] LOAD_DLL     pid=%lu base=0x%p\n",
                   de->dwProcessId, de->u.LoadDll.lpBaseOfDll);
            break;

        case UNLOAD_DLL_DEBUG_EVENT:
            printf("[DMA-DBG] UNLOAD_DLL   pid=%lu base=0x%p\n",
                   de->dwProcessId, de->u.UnloadDll.lpBaseOfDll);
            break;

        case EXCEPTION_DEBUG_EVENT:
        {
            auto& ex = de->u.Exception.ExceptionRecord;
            printf("[DMA-DBG] EXCEPTION    pid=%lu tid=%lu code=0x%lx addr=0x%p firstChance=%u\n",
                   de->dwProcessId, de->dwThreadId,
                   ex.ExceptionCode,
                   ex.ExceptionAddress,
                   de->u.Exception.dwFirstChance ? 1u : 0u);

            // On breakpoints (INT3 / hardware / single-step stop point)
            // peek at the faulting instruction via DMA so we have a
            // visible breadcrumb in the plugin console.
            const BOOL isBp = (ex.ExceptionCode == EXCEPTION_BREAKPOINT) ||
                              (ex.ExceptionCode == STATUS_BREAKPOINT);
            if (isBp && ex.ExceptionAddress &&
                (DWORD)de->dwProcessId == g_AttachedPid)
            {
                uint8_t instr[16] = { 0 };
                if (mem.Read((uintptr_t)ex.ExceptionAddress, instr, sizeof(instr)))
                {
                    printf("[DMA-DBG]   bp@0x%p bytes: %02X %02X %02X %02X %02X %02X %02X %02X\n",
                           ex.ExceptionAddress,
                           instr[0], instr[1], instr[2], instr[3],
                           instr[4], instr[5], instr[6], instr[7]);
                }
                else
                {
                    printf("[DMA-DBG]   bp@0x%p (DMA read failed)\n",
                           ex.ExceptionAddress);
                }
            }
            break;
        }

        case OUTPUT_DEBUG_STRING_EVENT:
            printf("[DMA-DBG] OUTPUT_DEBUG_STRING pid=%lu\n", de->dwProcessId);
            break;

        case RIP_EVENT:
            printf("[DMA-DBG] RIP_EVENT type=%lu\n", de->u.RipInfo.dwType);
            break;

        default:
            printf("[DMA-DBG] ?EVENT       pid=%lu code=%lu\n",
                   de->dwProcessId, (unsigned long)de->dwDebugEventCode);
            break;
        }
        fflush(stdout);

        // Returning 0 lets CE forward the event normally to the next
        // plugin and to the underlying Windows debug loop. We are an
        // observer; we don't want to suppress CE's own handling.
        return 0;
    }

    void InitAndRegister(PExportedFunctions ef, int pluginid)
    {
        if (!ef || !ef->RegisterFunction) return;

        DEBUGEVENTPLUGIN_INIT dbg = {};
        dbg.callbackroutine = OnDebugEvent;
        ef->RegisterFunction(pluginid, ptOnDebugEvent, &dbg);

        printf("[Debugger] ptOnDebugEvent registered — debugger attach supported.\n");
        fflush(stdout);
    }
}
