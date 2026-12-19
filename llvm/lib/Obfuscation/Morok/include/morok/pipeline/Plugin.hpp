// SPDX-License-Identifier: MIT
//
// Morok plugin entry declaration shared with the Obfuscation plugin wrapper.
#pragma once

#include "llvm/Passes/PassPlugin.h"

namespace morok::pipeline {
llvm::PassPluginLibraryInfo getPluginInfo();
} // namespace morok::pipeline
