//go:build !linux

package engine

import "syscall"

// Only Android (a linux build) needs the cap; elsewhere the system sizes sockets.
func setReceiveBuffer(syscall.RawConn, int) {}
func grantedReceiveBuffer(int) int          { return 0 }
