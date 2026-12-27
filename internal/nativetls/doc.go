// Package nativetls gives crypto/tls faster record ciphers on 32-bit ARM.
//
// Go has assembly for AES-GCM and ChaCha20-Poly1305 on 64-bit ARM but not on
// 32-bit, where the portable code takes several times the CPU of everything
// else a stream needs. Enable has crypto/tls use BoringSSL's NEON and ARMv8
// assembly there instead. Only the sealing and opening of records changes: the
// handshake, certificate verification and session resumption stay Go's own.
//
// crypto/tls has no setting for this. scripts/build_android.py builds the
// 32-bit ARM binary with a copy of the Go toolchain that has one more file in
// crypto/tls (scripts/_goroot), and the nuvio_native_tls build tag tells this
// package it is there. Every other build keeps Go's ciphers, and Enable does
// nothing.
package nativetls
