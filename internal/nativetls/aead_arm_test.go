//go:build cgo && linux

package nativetls

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"math/bits"
	"math/rand/v2"
	"testing"
)

// chachaReference is ChaCha20-Poly1305 written from RFC 8439 to be easy to
// check: one block at a time, with Poly1305 in big integers.
type chachaReference [32]byte

func (k chachaReference) xor(nonce []byte, counter uint32, dst, src []byte) {
	for ; len(src) > 0; counter++ {
		s := [16]uint32{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574}
		for i := range 8 {
			s[4+i] = binary.LittleEndian.Uint32(k[4*i:])
		}
		s[12] = counter
		for i := range 3 {
			s[13+i] = binary.LittleEndian.Uint32(nonce[4*i:])
		}
		x := s
		quarter := func(a, b, c, d int) {
			x[a] += x[b]
			x[d] = bits.RotateLeft32(x[d]^x[a], 16)
			x[c] += x[d]
			x[b] = bits.RotateLeft32(x[b]^x[c], 12)
			x[a] += x[b]
			x[d] = bits.RotateLeft32(x[d]^x[a], 8)
			x[c] += x[d]
			x[b] = bits.RotateLeft32(x[b]^x[c], 7)
		}
		for range 10 {
			quarter(0, 4, 8, 12)
			quarter(1, 5, 9, 13)
			quarter(2, 6, 10, 14)
			quarter(3, 7, 11, 15)
			quarter(0, 5, 10, 15)
			quarter(1, 6, 11, 12)
			quarter(2, 7, 8, 13)
			quarter(3, 4, 9, 14)
		}
		var block [64]byte
		for i := range x {
			binary.LittleEndian.PutUint32(block[4*i:], x[i]+s[i])
		}
		n := min(len(src), 64)
		for i := range n {
			dst[i] = src[i] ^ block[i]
		}
		dst, src = dst[n:], src[n:]
	}
}

func (k chachaReference) seal(nonce, plain, ad []byte) []byte {
	out := make([]byte, len(plain))
	k.xor(nonce, 1, out, plain)
	var polyKey [32]byte
	k.xor(nonce, 0, polyKey[:], polyKey[:])
	pad := func(b []byte) []byte { return append(bytes.Clone(b), make([]byte, (16-len(b)%16)%16)...) }
	message := append(pad(ad), pad(out)...)
	message = binary.LittleEndian.AppendUint64(message, uint64(len(ad)))
	message = binary.LittleEndian.AppendUint64(message, uint64(len(plain)))
	little := func(b []byte) *big.Int {
		r := make([]byte, len(b))
		for i := range b {
			r[len(b)-1-i] = b[i]
		}
		return new(big.Int).SetBytes(r)
	}
	for _, i := range []int{3, 7, 11, 15} {
		polyKey[i] &= 15
	}
	for _, i := range []int{4, 8, 12} {
		polyKey[i] &= 252
	}
	r, s, sum := little(polyKey[:16]), little(polyKey[16:]), new(big.Int)
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))
	for ; len(message) > 0; message = message[16:] {
		sum.Add(sum, little(append(bytes.Clone(message[:16]), 1)))
		sum.Mod(sum.Mul(sum, r), p)
	}
	sum.Add(sum, s)
	tag := make([]byte, 33)
	sum.FillBytes(tag)
	for i := range 16 {
		out = append(out, tag[32-i])
	}
	return out
}

// gcmFeatures are the ways this CPU can run AES-GCM.
func gcmFeatures(t *testing.T) []uint32 {
	cpu := cpuFeatures()
	if cpu&cpuNEON == 0 {
		t.Skip("no NEON")
	}
	modes := []uint32{cpuNEON}
	if cpu&cpuAES != 0 {
		modes = append(modes, cpuNEON|cpuAES)
	}
	if cpu&cpuPMULL != 0 {
		modes = append(modes, cpuNEON|cpuPMULL)
	}
	if len(modes) == 3 {
		modes = append(modes, cpu)
	}
	t.Logf("features %b, testing %b", cpu, modes)
	return modes
}

func testAEAD(t *testing.T, random *rand.Rand, name string, a cipher.AEAD, reference func(nonce, plain, ad []byte) []byte, n int) {
	t.Helper()
	fill := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(random.Uint32())
		}
		return b
	}
	plain, nonce, ad := fill(n), fill(nonceSize), fill([]int{0, 5, 13, 16, 40}[random.IntN(5)])
	want := reference(nonce, plain, ad)
	// TLS seals and opens in place, at any alignment.
	at := random.IntN(17)
	buffer := append(make([]byte, at), plain...)
	sealed := a.Seal(buffer[:at], nonce, buffer[at:], ad)
	if !bytes.Equal(sealed[at:], want) {
		t.Fatalf("%s: sealed %d bytes at %d wrong", name, n, at)
	}
	if apart := a.Seal(make([]byte, 3), nonce, plain, ad); !bytes.Equal(apart[3:], want) {
		t.Fatalf("%s: sealed %d bytes apart wrong", name, n)
	}
	guard := append(bytes.Clone(sealed), 0xa5, 0xa5, 0xa5, 0xa5)
	opened, err := a.Open(guard[at:at], nonce, guard[at:at+n+tagSize], ad)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatalf("%s: opened %d bytes at %d wrong: %v", name, n, at, err)
	}
	if !bytes.Equal(guard[at+n:], append(bytes.Clone(want[n:]), 0xa5, 0xa5, 0xa5, 0xa5)) || !bytes.Equal(guard[:at], make([]byte, at)) {
		t.Fatalf("%s: opening %d bytes at %d wrote outside them", name, n, at)
	}
	// Any flipped bit is refused, and nothing is written.
	damaged := bytes.Clone(want)
	damaged[random.IntN(len(damaged))] ^= 1 << random.IntN(8)
	before := bytes.Clone(damaged)
	if _, err := a.Open(damaged[:0], nonce, damaged, ad); err == nil {
		t.Fatalf("%s: opened a damaged message of %d bytes", name, n)
	}
	if !bytes.Equal(damaged, before) {
		t.Fatalf("%s: a refused message of %d bytes was written to", name, n)
	}
	if len(ad) > 0 {
		ad[random.IntN(len(ad))] ^= 1
		if _, err := a.Open(nil, nonce, want, ad); err == nil {
			t.Fatalf("%s: opened %d bytes with other additional data", name, n)
		}
	}
}

func testLengths(random *rand.Rand) []int {
	var lengths []int
	for n := range 700 {
		lengths = append(lengths, n)
	}
	for range 60 {
		lengths = append(lengths, 700+random.IntN(16384-700))
	}
	return append(lengths, 16384, 16385, 16384+256, 70001)
}

func TestGCMMatchesGo(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for _, cpu := range gcmFeatures(t) {
		for _, size := range []int{16, 32} {
			for _, n := range testLengths(random) {
				key := make([]byte, size)
				for i := range key {
					key[i] = byte(random.Uint32())
				}
				block, err := aes.NewCipher(key)
				if err != nil {
					t.Fatal(err)
				}
				reference, err := cipher.NewGCM(block)
				if err != nil {
					t.Fatal(err)
				}
				testAEAD(t, random, "AES-GCM", newGCMFor(key, cpu), func(nonce, plain, ad []byte) []byte { return reference.Seal(nil, nonce, plain, ad) }, n)
			}
		}
	}
}

func TestChaChaMatchesReference(t *testing.T) {
	gcmFeatures(t) // skips without NEON
	random := rand.New(rand.NewPCG(3, 4))
	for _, n := range testLengths(random) {
		var key chachaReference
		for i := range key {
			key[i] = byte(random.Uint32())
		}
		testAEAD(t, random, "ChaCha20-Poly1305", newChaCha(key[:]), key.seal, n)
	}
}

// Section 2.8.2 of RFC 8439, for the reference and the assembly alike.
func TestChaChaRFC8439(t *testing.T) {
	gcmFeatures(t)
	var key chachaReference
	for i := range key {
		key[i] = 0x80 + byte(i)
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	nonce, ad := unhex("070000004041424344454647"), unhex("50515253c0c1c2c3c4c5c6c7")
	plain := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	want := unhex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
		"3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
		"92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
		"3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691")
	if got := key.seal(nonce, plain, ad); !bytes.Equal(got, want) {
		t.Fatalf("reference: %x", got)
	}
	if got := newChaCha(key[:]).Seal(nil, nonce, plain, ad); !bytes.Equal(got, want) {
		t.Fatalf("assembly: %x", got)
	}
}

type referenceAEAD struct {
	cipher.AEAD
	key chachaReference
}

func (r referenceAEAD) Seal(dst, nonce, plain, ad []byte) []byte {
	return append(dst, r.key.seal(nonce, plain, ad)...)
}
func (r referenceAEAD) Open(dst, nonce, sealed, ad []byte) ([]byte, error) {
	// ChaCha20 is its own inverse, so sealing the ciphertext gives the plaintext.
	plain := r.key.seal(nonce, sealed[:len(sealed)-tagSize], nil)[:len(sealed)-tagSize]
	if !bytes.Equal(r.key.seal(nonce, plain, ad), sealed) {
		return nil, errOpen
	}
	return append(dst, plain...), nil
}

func TestSelfTestTags(t *testing.T) {
	for _, c := range []struct {
		name, want string
		key        []byte
	}{{"GCM128", selfTestGCM128, selfTestBytes(16, 1)}, {"GCM256", selfTestGCM256, selfTestBytes(32, 2)}} {
		block, err := aes.NewCipher(c.key)
		if err != nil {
			t.Fatal(err)
		}
		g, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(selfTestRun(g)); got != c.want {
			t.Errorf("selfTest%s = %q", c.name, got)
		}
	}
	if got := hex.EncodeToString(selfTestRun(referenceAEAD{key: chachaReference(selfTestBytes(32, 3))})); got != selfTestChaCha {
		t.Errorf("selfTestChaCha = %q", got)
	}
	for _, cpu := range gcmFeatures(t) {
		if !selfTest(cpu) {
			t.Errorf("self-test failed with features %b", cpu)
		}
	}
}

func BenchmarkOpen(b *testing.B) {
	cpu := cpuFeatures()
	native := map[string]cipher.AEAD{
		"AES-128-GCM/NEON":  newGCMFor(selfTestBytes(16, 1), cpuNEON),
		"ChaCha20-Poly1305": newChaCha(selfTestBytes(32, 3)),
	}
	if cpu&cpuAES != 0 && cpu&cpuPMULL != 0 {
		native["AES-128-GCM/ARMv8"] = newGCMFor(selfTestBytes(16, 1), cpu)
	}
	block, _ := aes.NewCipher(selfTestBytes(16, 1))
	native["AES-128-GCM/Go"], _ = cipher.NewGCM(block)
	for name, a := range native {
		b.Run(name, func(b *testing.B) {
			nonce, ad := make([]byte, nonceSize), make([]byte, 5)
			sealed, out := a.Seal(nil, nonce, make([]byte, 16384), ad), make([]byte, 0, 16384)
			b.SetBytes(16384)
			for b.Loop() {
				if _, err := a.Open(out, nonce, sealed, ad); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
