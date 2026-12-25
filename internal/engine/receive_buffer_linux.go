package engine

import "syscall"

// setReceiveBuffer must run before connect: the window scale is agreed then.
// A refusal leaves the system's own sizing, so it never fails a connection.
func setReceiveBuffer(conn syscall.RawConn, size int) {
	if size <= 0 {
		return
	}
	_ = conn.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, size)
	})
}

// grantedReceiveBuffer reports what the system allows of size (net.core.rmem_max
// caps it silently, and apps may not read that), by asking on a spare socket.
func grantedReceiveBuffer(size int) int {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0
	}
	defer syscall.Close(fd)
	if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, size) != nil {
		return 0
	}
	// The kernel reports double what it was asked for, to cover its bookkeeping.
	got, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	if err != nil {
		return 0
	}
	return got / 2
}
