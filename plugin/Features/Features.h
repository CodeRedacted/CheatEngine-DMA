// plugin/Features/Features.h
//
// Declares the additional right-click-menu features exposed by the DMA
// Cheat Engine plugin: a process module "Dumper" and a multi-strategy
// "Find references to an address" (xref) scanner.
//
// Both register as ptMemoryView (PluginType value 1) which causes Cheat
// Engine to insert our entries into the Memory View right-click menu.
// Each callback receives the current disassembler / disassembler-selection
// / hex-view address triple — see cepluginsdk.h.
#pragma once

// Forward declaration of the Cheat Engine plugin SDK struct, to avoid
// pulling Windows.h+lauxlib.h here.
struct _ExportedFunctions;
typedef struct _ExportedFunctions *PExportedFunctions;

namespace Features
{
    // Called once from CEPlugin_InitializePlugin. Registers both the
    // Dumper and the XRef menu items with Cheat Engine.
    void InitAndRegister(PExportedFunctions ef, int pluginid);
}
