// plugin/Debugger/dma_debugger.h
//
// Registers a ptOnDebugEvent (PluginType value 2) callback so Cheat
// Engine forwards every debug event the target process raises to us.
// This is the plugin SDK's official entry point for "be part of CE's
// debugger pipeline" — by handling these events we make CE believe
// the plugin is in the debug loop, which is the cleanest "Debugger
// Attached supported" we can give without driving a full debugger
// (which PCIe DMA cannot do — there's no in-band debug API path to
// the target CPU).
#pragma once

struct _ExportedFunctions;
typedef struct _ExportedFunctions *PExportedFunctions;

namespace DMADebugger
{
    // Registers the ptOnDebugEvent plugin entry. Reentrant-safe; the
    // callback logging is single-cheap-printf per event.
    void InitAndRegister(PExportedFunctions ef, int pluginid);
}
