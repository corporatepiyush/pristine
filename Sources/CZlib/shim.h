#ifndef PRISTINE_CZLIB_SHIM_H
#define PRISTINE_CZLIB_SHIM_H

// Stable entry point for the system zlib. SwiftPM links `-lz`; Linux images
// need zlib1g-dev, macOS uses the SDK/Homebrew zlib headers.
#include <zlib.h>

#endif /* PRISTINE_CZLIB_SHIM_H */
