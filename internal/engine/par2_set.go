package engine

// The recovery set a PAR2 index describes: its slices and their checksums, the
// recovery blocks of its volumes, and a scanner that takes packets out of a
// PAR2 file's bytes as they arrive.
//
// Ported from AIOStreams' engine (crates/usenet/src/par2, AGPL-3.0; see
// NOTICE.md).

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"strconv"
	"strings"
)

var (
	par2MainType     = []byte("PAR 2.0\x00Main\x00\x00\x00\x00")
	par2IFSCType     = []byte("PAR 2.0\x00IFSC\x00\x00\x00\x00")
	par2RecoveryType = []byte("PAR 2.0\x00RecvSlic")
)

// Slice sizes larger than this are taken for misreads.
const par2MaxSlice = 1 << 32

type par2Description struct {
	id, md5, md5_16k [16]byte
	length           int64
	name             string
}

// par2SetFile is a file of a recovery set: its slices' MD5 and CRC32, each over
// the slice padded with zeros to the slice size.
type par2SetFile struct {
	description par2Description
	slices      []par2SliceSum
	// first is its first slice's place among the set's.
	first int
}

type par2SliceSum struct {
	md5 [16]byte
	crc uint32
}

// par2Set is what a repair needs to know of a recovery set, from its index.
type par2Set struct {
	slice int64
	// files are in the set's order, which numbers the slices.
	files []par2SetFile
}

// par2Packets yields the packets in a PAR2 file's bytes: kind, where the
// packet starts, and its body; tolerant of cut-short files and of bytes
// between packets. Bodies are checked when checked is set.
func par2Packets(b []byte, checked bool, each func(kind []byte, start int, body []byte)) {
	at := 0
	for at+64 <= len(b) {
		if !bytes.Equal(b[at:at+8], par2Magic) {
			next := bytes.Index(b[at+1:], par2Magic)
			if next < 0 {
				return
			}
			at += 1 + next
			continue
		}
		n := binary.LittleEndian.Uint64(b[at+8:])
		// A length lost with an article, or a file cut short: on to the next packet.
		if n < 64 || n > uint64(len(b)-at) {
			at += len(par2Magic)
			continue
		}
		start, end := at, at+int(n)
		at = end
		if !checked || md5Equal(b[start+32:end], b[start+16:start+32]) {
			each(b[start+48:start+64], start, b[start+64:end])
		}
	}
}

func md5Equal(data, sum []byte) bool {
	got := md5.Sum(data)
	return bytes.Equal(got[:], sum)
}

func parsePar2Description(body []byte) (par2Description, bool) {
	var d par2Description
	if len(body) < 56 {
		return d, false
	}
	name := body[56:]
	if i := bytes.IndexByte(name, 0); i >= 0 {
		name = name[:i]
	}
	d.name = strings.TrimSpace(strings.ToValidUTF8(string(name), "�"))
	if d.name == "" {
		return d, false
	}
	copy(d.id[:], body[:16])
	copy(d.md5[:], body[16:32])
	copy(d.md5_16k[:], body[32:48])
	d.length = int64(binary.LittleEndian.Uint64(body[48:56]))
	return d, d.length >= 0
}

// parsePar2Set reads a set from the bytes of a PAR2 file; false when its main,
// description or checksum packets for a file are missing.
func parsePar2Set(b []byte) (*par2Set, bool) {
	var slice uint64
	var ids [][16]byte
	haveMain := false
	var descriptions []par2Description
	type sums struct {
		id    [16]byte
		pairs []par2SliceSum
	}
	var all []sums
	bad := false
	par2Packets(b, true, func(kind []byte, _ int, body []byte) {
		switch {
		case bytes.Equal(kind, par2MainType) && !haveMain && len(body) >= 12:
			n := int(binary.LittleEndian.Uint32(body[8:12]))
			if n < 0 || 12+16*n > len(body) {
				bad = true
				return
			}
			haveMain = true
			slice = binary.LittleEndian.Uint64(body[:8])
			for i := 0; i < n; i++ {
				var id [16]byte
				copy(id[:], body[12+16*i:])
				ids = append(ids, id)
			}
		case bytes.Equal(kind, par2FileDescType):
			if d, ok := parsePar2Description(body); ok {
				descriptions = append(descriptions, d)
			}
		case bytes.Equal(kind, par2IFSCType) && len(body) >= 16:
			s := sums{}
			copy(s.id[:], body[:16])
			for p := body[16:]; len(p) >= 20; p = p[20:] {
				var pair par2SliceSum
				copy(pair.md5[:], p[:16])
				pair.crc = binary.LittleEndian.Uint32(p[16:20])
				s.pairs = append(s.pairs, pair)
			}
			all = append(all, s)
		}
	})
	if bad || !haveMain || slice == 0 || slice > par2MaxSlice || slice%4 != 0 {
		return nil, false
	}
	set := &par2Set{slice: int64(slice)}
	first := 0
	for _, id := range ids {
		var d *par2Description
		for i := range descriptions {
			if descriptions[i].id == id {
				d = &descriptions[i]
				break
			}
		}
		if d == nil {
			return nil, false
		}
		var pairs []par2SliceSum
		found := false
		for _, s := range all {
			if s.id == id {
				pairs, found = s.pairs, true
				break
			}
		}
		if !found || int64(len(pairs)) != (d.length+set.slice-1)/set.slice {
			return nil, false
		}
		set.files = append(set.files, par2SetFile{description: *d, slices: pairs, first: first})
		first += len(pairs)
	}
	return set, true
}

func (s *par2Set) inputs() int {
	n := 0
	for _, f := range s.files {
		n += len(f.slices)
	}
	return n
}

// checks reports whether bytes are slice n of the set as PAR2 checksummed it:
// the file's bytes, zeros past its end.
func (s *par2Set) checks(n int, b []byte) bool {
	var file *par2SetFile
	for i := len(s.files) - 1; i >= 0; i-- {
		if s.files[i].first <= n {
			file = &s.files[i]
			break
		}
	}
	if file == nil || n-file.first >= len(file.slices) {
		return false
	}
	used := min(file.description.length-int64(n-file.first)*s.slice, s.slice)
	if int64(len(b)) != s.slice {
		return false
	}
	for _, c := range b[used:] {
		if c != 0 {
			return false
		}
	}
	sum := md5.Sum(b)
	return sum == file.slices[n-file.first].md5
}

func isPar2Recovery(kind []byte) bool { return bytes.Equal(kind, par2RecoveryType) }

func par2RecoveryLen(slice int64) int64 { return 68 + slice }

func par2RecoveryBlock(packet []byte) (uint32, []byte) {
	return binary.LittleEndian.Uint32(packet[64:68]), packet[68:]
}

// par2Scanner takes PAR2 packets out of a file's bytes as they arrive, holding
// no more than the packet being taken: each whose body checks, by kind, offset
// in the file and bytes. Bytes between packets, and the zeros standing in for
// lost articles, are passed over.
type par2Scanner struct {
	buf []byte
	// at is the file offset of buf[0].
	at int64
	// skip is what is still to come of a packet passed over.
	skip int64
	// limit: longer packets are taken for damage, and the next magic sought.
	limit int64
}

func newPar2Scanner(limit int64) *par2Scanner { return &par2Scanner{limit: limit} }

// push takes the file's next bytes. take says, by kind and length, which
// packets to hold whole.
func (s *par2Scanner) push(b []byte, take func(kind []byte, n int64) bool, each func(kind []byte, offset int64, packet []byte)) {
	passed := min(s.skip, int64(len(b)))
	s.skip -= passed
	s.at += passed
	s.buf = append(s.buf, b[passed:]...)
	start := 0
	for {
		i := bytes.Index(s.buf[start:], par2Magic)
		if i < 0 {
			// A magic may begin in the last bytes.
			start = max(start, len(s.buf)-(len(par2Magic)-1))
			break
		}
		start += i
		rest := s.buf[start:]
		if len(rest) < 64 {
			break
		}
		n := int64(binary.LittleEndian.Uint64(rest[8:16]))
		if n < 64 || n > s.limit {
			start += len(par2Magic)
			continue
		}
		kind := rest[48:64]
		if !take(kind, n) {
			if int64(len(rest)) >= n {
				start += int(n)
				continue
			}
			s.skip = n - int64(len(rest))
			start = len(s.buf)
			break
		}
		if int64(len(rest)) < n {
			break
		}
		packet := rest[:n]
		if md5Equal(packet[32:], packet[16:32]) {
			each(kind, s.at+int64(start), packet)
		}
		start += int(n)
	}
	start = max(start, 0)
	s.buf = append(s.buf[:0], s.buf[start:]...)
	s.at += int64(start)
}

// par2BlocksOf reads volNN+MM: the blocks a recovery volume's name says it holds.
func par2BlocksOf(name string) (uint32, bool) {
	lower := strings.ToLower(name)
	stem, ok := strings.CutSuffix(lower, ".par2")
	if !ok {
		return 0, false
	}
	i := strings.LastIndex(stem, ".vol")
	if i < 0 {
		return 0, false
	}
	_, blocks, ok := strings.Cut(stem[i+len(".vol"):], "+")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseUint(blocks, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(n), true
}
