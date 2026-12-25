package engine

import (
	"context"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestReceiveBufferSharesTheBudget(t *testing.T) {
	if got := receiveBuffer(0); got != 0 {
		t.Fatalf("no connections: %d", got)
	}
	for _, connections := range []int{1, 8, 20, 50, 100, 500} {
		got := receiveBuffer(connections)
		if got == 0 {
			if n := grantedReceiveBuffer(maxReceiveBuffer); n*connections >= minReceiveTotal && connections >= 3 {
				t.Errorf("%d connections left uncapped although the system allows %d", connections, n)
			}
			continue
		}
		if got < minReceiveBuffer || got > maxReceiveBuffer {
			t.Errorf("%d connections: %d out of range", connections, got)
		}
		if got > minReceiveBuffer && got*connections > receiveBudget {
			t.Errorf("%d connections: %d exceeds the budget", connections, got*connections)
		}
	}
}

// A sender must stall once the capped socket is full and unread.
func TestProviderDialCapsUnreadData(t *testing.T) {
	const size = 128 << 10
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sent := make(chan int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			sent <- -1
			return
		}
		defer c.Close()
		c.(*net.TCPConn).SetWriteBuffer(16 << 10)
		c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		n, _ := c.Write(make([]byte, 32<<20))
		sent <- n
	}()
	conn, err := providerDial(ln.Addr().String(), nil, true, size)(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, _ := conn.(*net.TCPConn).SyscallConn()
	raw.Control(func(fd uintptr) {
		got, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
		if err != nil || got != 2*size {
			t.Errorf("SO_RCVBUF = %d, %v; want %d", got, err, 2*size)
		}
	})
	n := <-sent
	if n <= 0 || n > 1<<20 {
		t.Fatalf("sender got %d bytes ahead of a reader with a %d byte buffer", n, size)
	}
	if got, _ := io.Copy(io.Discard, conn); got < int64(n) {
		t.Fatalf("read %d of %d bytes", got, n)
	}
}
