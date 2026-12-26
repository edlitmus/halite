package beacon

import "syscall"

// O_EVTONLY opens for notification only, so a watch does not keep a
// volume from being unmounted.
const kqueueOpenFlags = syscall.O_EVTONLY
