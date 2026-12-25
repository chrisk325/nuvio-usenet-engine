package engine

// receiveBudget bounds how much unread provider data the kernel may hold, and
// so how much may be in flight to the device, across all provider connections.
// Left alone, Linux grows each socket to several MiB on its own; with every
// connection of a large account reading ahead, that lets hundreds of MiB
// arrive in one burst, outside the engine's memory limit. TV boxes with little
// memory and a weak Wi-Fi driver may not survive it. 8 MiB in flight still
// carries 640 Mbps at a 100 ms round trip.
const receiveBudget = 8 << 20

// Below minReceiveTotal the cap itself could hold playback back (it carries
// 240 Mbps at 100 ms), so sockets the system would limit that far are left alone.
const minReceiveTotal = 3 << 20

const (
	minReceiveBuffer = 64 << 10
	maxReceiveBuffer = 1 << 20
)

// receiveBuffer is each socket's share of receiveBudget for an account set of
// connections sockets, or 0 to leave the system's own sizing.
func receiveBuffer(connections int) int {
	if connections <= 0 {
		return 0
	}
	size := min(max(receiveBudget/connections, minReceiveBuffer), maxReceiveBuffer)
	if granted := grantedReceiveBuffer(size); granted*connections < minReceiveTotal {
		return 0
	}
	return size
}
