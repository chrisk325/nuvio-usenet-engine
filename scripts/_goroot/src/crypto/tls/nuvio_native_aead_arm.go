// Added to the Go toolchain copy that builds the 32-bit ARM engine; see
// internal/nativetls and scripts/build_android.py. Not part of Go.

package tls

import "crypto/cipher"

// NuvioUseNativeAEADs has record protection use the AEADs gcm and chacha return
// for a key in place of Go's, wherever they return one. preferGCM is whether
// the CPU has instructions for AES-GCM, which orders the offered cipher suites
// as on CPUs Go has assembly for. It must be called before any connection is
// made. Nothing else about a connection changes: nonces, sequence numbers and
// limits stay with the types that wrap the AEAD.
func NuvioUseNativeAEADs(gcm, chacha func(key []byte) cipher.AEAD, preferGCM bool) {
	native := func(id uint16) func([]byte) cipher.AEAD {
		switch id {
		case TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
			TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			TLS_RSA_WITH_AES_128_GCM_SHA256, TLS_RSA_WITH_AES_256_GCM_SHA384:
			return gcm
		case TLS_CHACHA20_POLY1305_SHA256,
			TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
			return chacha
		}
		return nil
	}
	wrap := func(build func(key, fixedNonce []byte) aead, native func([]byte) cipher.AEAD) func(key, fixedNonce []byte) aead {
		return func(key, fixedNonce []byte) aead {
			a := build(key, fixedNonce)
			replacement := native(key)
			if replacement == nil {
				return a
			}
			switch a := a.(type) {
			case *prefixNonceAEAD:
				a.aead = replacement
			case *xorNonceAEAD:
				a.aead = replacement
			}
			return a
		}
	}
	for _, suite := range cipherSuites {
		if n := native(suite.id); n != nil && suite.aead != nil {
			suite.aead = wrap(suite.aead, n)
		}
	}
	for _, suite := range cipherSuitesTLS13 {
		if n := native(suite.id); n != nil {
			suite.aead = wrap(suite.aead, n)
		}
	}
	hasAESGCMHardwareSupport = hasAESGCMHardwareSupport || preferGCM
}
