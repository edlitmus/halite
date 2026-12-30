//go:build !unix

package cli

// CloseInheritedDescriptors does nothing on Windows. A Windows child gets
// only the handles its parent marks inheritable and names explicitly
// (CreateProcess with bInheritHandles, or a PROC_THREAD_ATTRIBUTE_HANDLE_LIST),
// and Go's os/exec passes none beyond 0-2, so the service control manager
// does not hand a service anything to close.
func CloseInheritedDescriptors() int { return 0 }
