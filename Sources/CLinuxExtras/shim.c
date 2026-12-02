#include "shim.h"

// SwiftPM requires at least one translation unit for a C target. The header
// carries the actual re-exports; this anchor keeps the target linkable.
int pristine_clinuxextras_anchor(void) { return 0; }
