//go:build cgo && linux && nuvio_native_tls

package nativetls

import "crypto/tls"

// Enable has every TLS connection made from now on use the native ciphers. It
// reports false, leaving Go's in place, when the CPU has no NEON or the ciphers
// fail their self-test. Call it once, before the first connection.
func Enable() bool {
	cpu := cpuFeatures()
	if cpu&cpuNEON == 0 || !selfTest(cpu) {
		return false
	}
	// With AES instructions AES-GCM is the faster cipher, so it is offered first
	// as Go does wherever it has assembly for them.
	tls.NuvioUseNativeAEADs(newGCM, newChaCha, cpu&cpuAES != 0 && cpu&cpuPMULL != 0)
	return true
}
