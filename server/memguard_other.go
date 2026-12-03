//go:build !linux

package server

import "context"

// StartExecMemoryGuard is a no-op on non-Linux platforms.
func StartExecMemoryGuard(_ context.Context, _ ExecPrivilege) {}

func registerManagedBrowserPID(_ int, _ string) uint64 { return 0 }

func unregisterManagedBrowserPID(_ int, _ uint64) {}

func adjustManagedStdioMCP(_ int64) {}
