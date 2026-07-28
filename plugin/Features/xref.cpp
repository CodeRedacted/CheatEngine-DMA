// plugin/Features/xref.cpp
//
// "DMA: Find references to an address" — a right-click menu entry on
// the Cheat Engine Memory View that approximates CE's "Find out what
// writes/accesses this address" feature through the DMA backend.
//
// We cannot set HW debug registers (DR0..DR3), single-step or
// continue from a debug exception over PCIe DMA: the target CPU is
// fully isolated. So we approximate by static / dynamic byte scanning
// across the target process's VAD regions using DMALibrary.
//
// Three scan strategies, all best-effort, all using mem.Read for DMA:
//
//   1. RIP-relative offset scan  (instruction operand: [RIP + disp32])
//      Walks executable IMAGE regions (.text of every loaded module)
//      and for each 4-byte window compute base+i+L+disp32 where L is
//      tried across typical x86_64 instruction lengths (4..8 covers
//      virtually all RIP-relative operands in real-world code).
//
//   2. Absolute 64-bit pointer scan (instruction: MOV Rxx, [imm64])
//      Walks IMAGE regions looking for the 8-byte target address
//      occurring verbatim — covers LEA, MOV with 64-bit immediate,
//      and giant data tables of pointers.
//
//   3. Reverse 8-byte pointer scan
//      Walks EVERY committed region (incl. heap, stacks) looking for
//      any 8-byte slot equal to the target. This is the closest DMA
//      equivalent to "what points at this address" and is what Cheat
//      Engine users actually want most of the time.
//
// Sized caps per region: 64 MB for code, 32 MB for data — scans
// stay snappy and avoid OOM on fat processes. Results stream to the
// plugin's stdout console (AllocConsole from DllMain) AND to a single
// ShowMessage() summary so it shows up in CE's status bar.
#include <windows.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <vector>
#include <list>

#include "CheatEngine/cepluginsdk.h"
#include <DMALibrary/Memory/Memory.h>
#include "Memory/vad.h"
#include "Memory/memmy.h"
#include "Hooks/hooks.h"
#include "Features.h"

extern ExportedFunctions Exported;
extern Memory mem;

namespace Features
{
    static constexpr char kXrefName[]      = "DMA: Find references to address";
    static constexpr char kXrefShortcut[] = "";

    // Cap per-region reads to keep scans quick and memory bounded.
    static constexpr size_t kMaxImageScanBytes   = 64ULL * 1024 * 1024;  // 64 MB
    static constexpr size_t kMaxReverseScanBytes = 32ULL * 1024 * 1024;  // 32 MB

    static size_t g_hits = 0;

    static bool IsImageRegion(const c_memory_region<vad_info>& r)
    {
        // vad_info::_fImage is set by the ctor from VMMDLL_MAP_VADENTRY
        // and discards VADs that aren't backed by a mapped image (loaded
        // .exe / .dll). That's exactly what we want for instruction
        // analysis — non-image regions don't contain code.
        return r.get_object().get_image() != 0;
    }

    // Matches a 4-byte signed disp32 inside buf at offset i against
    // the target through any RIP-relative instruction length L.
    static void ScanRipRelative(uintptr_t regionBase,
                                const uint8_t* buf,
                                size_t size,
                                uintptr_t target)
    {
        for (size_t i = 0; i + 4 <= size; ++i)
        {
            int32_t disp;
            memcpy(&disp, buf + i, 4);

            uintptr_t insAddr = regionBase + i;
            // Try common x86_64 instruction lengths that use [RIP+disp32]:
            //   4 bytes: rare but possible (single-byte opcode + ModRM)
            //   5..8   : typical (1-byte opcode + ModRM + disp32
            //                       or 2-byte VEX/EVEX + ModRM + disp32)
            for (int L = 4; L <= 8; ++L)
            {
                if ((uint64_t)(insAddr + L + (int64_t)disp) == (uint64_t)target)
                {
                    printf("[Xref][rip] region=0x%llx insAddr=0x%llx len=%d disp=%+d -> 0x%llx\n",
                           (unsigned long long)regionBase,
                           (unsigned long long)insAddr,
                           L,
                           disp,
                           (unsigned long long)target);
                    ++g_hits;
                    break; // one match per window; advance to next i
                }
            }
        }
    }

    // Matches an 8-byte slot equal to target inside buf.
    static void ScanAbsolutePointer(uintptr_t regionBase,
                                    const uint8_t* buf,
                                    size_t size,
                                    uintptr_t target)
    {
        for (size_t i = 0; i + 8 <= size; ++i)
        {
            uint64_t v;
            memcpy(&v, buf + i, 8);
            if (v == (uint64_t)target)
            {
                printf("[Xref][abs] 0x%llx holds 0x%llx (in code/IMAGE at 0x%llx+%zu)\n",
                       (unsigned long long)(regionBase + i),
                       (unsigned long long)target,
                       (unsigned long long)regionBase, i);
                ++g_hits;
            }
        }
    }

    static void ScanReversePointer(uintptr_t regionBase,
                                   const uint8_t* buf,
                                   size_t size,
                                   uintptr_t target)
    {
        for (size_t i = 0; i + 8 <= size; ++i)
            {
                uint64_t v;
                memcpy(&v, buf + i, 8);
                if (v == (uint64_t)target)
                {
                    printf("[Xref][rev] 0x%llx references 0x%llx\n",
                           (unsigned long long)(regionBase + i),
                           (unsigned long long)target);
                    ++g_hits;
                }
            }
    }

    BOOL __stdcall Xref_OnMemoryView(UINT_PTR* disassembleraddress,
                                     UINT_PTR* selected_disassembler_address,
                                     UINT_PTR* hexviewaddress)
    {
        UINT_PTR target = 0;
        if (hexviewaddress && *hexviewaddress)
            target = *hexviewaddress;
        else if (selected_disassembler_address && *selected_disassembler_address)
            target = *selected_disassembler_address;

        if (!target)
        {
            if (Exported.ShowMessage)
                Exported.ShowMessage(const_cast<char*>(
                    "[Xref] No address selected — right-click an address in Memory View."));
            return FALSE;
        }

        printf("[Xref] === scanning for references to 0x%llx ===\n",
               (unsigned long long)target);
        fflush(stdout);
        g_hits = 0;

        // Pull the VAD regions from the existing cache. get_memory_region()
        // takes the cache's mutex internally so concurrent UI callbacks
        // won't race the OpenProcess hook that updates it.
        auto regions = Hooks::get_memory_region();

        // Pass 1: inside IMAGE regions only — RIP-relative and abs pointer
        //         scans. Both assume the region is code.
        for (auto& r : regions)
        {
            uintptr_t base = r.get_region_start();
            size_t size = r.get_region_size();
            if (size == 0) continue;
            if (size > kMaxImageScanBytes) size = kMaxImageScanBytes;

            std::vector<uint8_t> buf(size);
            if (!mem.Read(base, buf.data(), size))
            {
                printf("[Xref] skip region 0x%llx (DMA read failed)\n",
                       (unsigned long long)base);
                continue;
            }

            if (IsImageRegion(r))
            {
                ScanRipRelative(base, buf.data(), size, target);
                ScanAbsolutePointer(base, buf.data(), size, target);
            }
        }

        // Pass 2: reverse pointer scan — every committed region. This is
        //         the most useful mode for heap/object pointers.
        for (auto& r : regions)
        {
            uintptr_t base = r.get_region_start();
            size_t size = r.get_region_size();
            if (size == 0) continue;
            if (size > kMaxReverseScanBytes) size = kMaxReverseScanBytes;

            std::vector<uint8_t> buf(size);
            if (!mem.Read(base, buf.data(), size))
                continue;

            ScanReversePointer(base, buf.data(), size, target);
        }

        char msg[256] = { 0 };
        snprintf(msg, sizeof(msg),
                 "[Xref] Done. %zu hit(s) for 0x%llx.",
                 g_hits, (unsigned long long)target);

        printf("%s\n", msg);
        fflush(stdout);

        if (Exported.ShowMessage)
            Exported.ShowMessage(msg);

        return TRUE;
    }

    void InitAndRegister(PExportedFunctions ef, int pluginid)
    {
        if (!ef) return;

        // Dumper
        if (ef->RegisterFunction)
        {
            MEMORYVIEWPLUGIN_INIT dumper = {};
            dumper.name = const_cast<char*>(kDumperName);
            dumper.callbackroutine = Dumper_OnMemoryView;
            dumper.shortcut = const_cast<char*>(kDumperShortcut);
            ef->RegisterFunction(pluginid, ptMemoryView, &dumper);
        }

        // Xref
        if (ef->RegisterFunction)
        {
            MEMORYVIEWPLUGIN_INIT xref = {};
            xref.name = const_cast<char*>(kXrefName);
            xref.callbackroutine = Xref_OnMemoryView;
            xref.shortcut = const_cast<char*>(kXrefShortcut);
            ef->RegisterFunction(pluginid, ptMemoryView, &xref);
        }

        printf("[Features] Dumper + Xref registered as ptMemoryView.\n");
        fflush(stdout);
    }
}
