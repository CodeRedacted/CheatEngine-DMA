// plugin/Features/dumper.cpp
//
// "DMA: Dump module to disk" — a right-click menu entry on the Cheat
// Engine Memory View that dumps the PE image at the currently selected
// hex/disasm address out to a file on the local machine.
//
// Backed by DMALibrary::Memory::DumpMemory which already walks the PE
// headers, rewrites section file offsets to virtual addresses, reads the
// full SizeOfImage via DMA, and writes it to disk via CreateFileW.
//
// Output path defaults to %TEMP%\dma_dump_<address>.bin. We deliberately
// do not pop a Save-As dialog to keep the plugin dependency-free
// (no Delphi VCL forms in Win32 build) and the round-trip fast.
//
// Register as PluginType ptMemoryView (value 1) per cepluginsdk.h.
#include <windows.h>
#include <cstdio>
#include <string>

#include "CheatEngine/cepluginsdk.h"
#include <DMALibrary/Memory/Memory.h>
#include "Features.h"

// The plugin keeps a single global ExportedFunctions instance in main.c;
// expose it so our callbacks can drive Exported.ShowMessage.
extern ExportedFunctions Exported;

// mem is the global Memory instance from DMALibrary/Memory/Memory.h.
extern Memory mem;

namespace Features
{
    // The init struct (MEMORYVIEWPLUGIN_INIT) holds raw char* which the
    // SDK expects to live at least as long as the plugin DLL. A const
    // array in .rdata satisfies this without dynamic allocation.
    static constexpr char kDumperName[]      = "DMA: Dump module to disk";
    static constexpr char kDumperShortcut[] = "";

    //
    // Build a default dump path under %TEMP% so the user always has
    // write permissions. Format: dma_dump_<hex address>.bin
    //
    static void MakeDefaultDumpPath(UINT_PTR baseAddress, char outPath[MAX_PATH])
    {
        char tempDir[MAX_PATH] = { 0 };
        DWORD len = GetTempPathA(MAX_PATH, tempDir);
        if (len == 0 || len > MAX_PATH)
            strcpy(tempDir, "C:\\");

        snprintf(outPath, MAX_PATH, "%sdma_dump_0x%llx.bin",
                 tempDir, (unsigned long long)baseAddress);
    }

    BOOL __stdcall Dumper_OnMemoryView(UINT_PTR* disassembleraddress,
                                       UINT_PTR* selected_disassembler_address,
                                       UINT_PTR* hexviewaddress)
    {
        // CE passes NULL/0 for whichever view doesn't currently have a
        // selection. Prefer the explicit hex-view selection (the user
        // right-clicked there); fall back to disassembler selection.
        UINT_PTR target = 0;
        if (hexviewaddress && *hexviewaddress)
            target = *hexviewaddress;
        else if (selected_disassembler_address && *selected_disassembler_address)
            target = *selected_disassembler_address;

        if (!target)
        {
            if (Exported.ShowMessage)
                Exported.ShowMessage(const_cast<char*>(
                    "[DMA Dumper] No address selected — right-click an address in Memory View."));

            printf("[DMA Dumper] No address selected, aborting.\n");
            fflush(stdout);
            return FALSE;
        }

        char path[MAX_PATH] = { 0 };
        MakeDefaultDumpPath(target, path);

        printf("[DMA Dumper] Dumping 0x%llx -> %s\n",
               (unsigned long long)target, path);
        fflush(stdout);

        BOOL ok = mem.DumpMemory(target, path);

        char msg[512] = { 0 };
        if (ok)
            snprintf(msg, sizeof(msg), "[DMA Dumper] Saved -> %s\nBase: 0x%llx",
                     path, (unsigned long long)target);
        else
            snprintf(msg, sizeof(msg),
                     "[DMA Dumper] DumpMemory failed for 0x%llx (not a valid PE header?)",
                     (unsigned long long)target);

        printf("%s\n", msg);
        fflush(stdout);

        if (Exported.ShowMessage)
            Exported.ShowMessage(msg);

        return ok;
    }
}
