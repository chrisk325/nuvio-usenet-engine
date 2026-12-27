//go:build !(cgo && linux && arm && nuvio_native_tls)

package nativetls

// Enable does nothing: this build has Go's ciphers only.
func Enable() bool { return false }
