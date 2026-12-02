// PRISTINE Linux portability shim.
//
// Swift's `Glibc` modulemap on Linux ("semi-complete" by design) does not
// include <sys/epoll.h>, <sys/eventfd.h> or <sys/sendfile.h>, so `epoll_*`,
// `eventfd`, `epoll_event`, `EPOLL*`, `EFD_*` and the Linux `sendfile`
// prototype are invisible to `import Glibc`.
//
// Importing this module re-exports those headers through the Clang importer
// with the system's real layouts and prototypes. The header is intentionally
// empty on non-Linux platforms so the SwiftPM target stays portable.
#ifndef PRISTINE_CLINUX_EXTRAS_H
#define PRISTINE_CLINUX_EXTRAS_H

#ifdef __linux__
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/sendfile.h>
#endif

#endif /* PRISTINE_CLINUX_EXTRAS_H */
