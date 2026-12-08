package engine

// Articles the engine keeps itself: rebuilt by PAR2 repairs, as no provider
// has them. Reads find them by message-id as if a provider had them, for every
// session and across restarts, so a repaired release plays whole from then on.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/javi11/nntppool/v4"
)

// repairedStoreLimit bounds what rebuilt articles take on disk; the least
// recently written go first.
const repairedStoreLimit = 512 << 20

var repairedMagic = []byte("NRA1")

type repairedArticle struct {
	id   string
	meta nntppool.YEncMeta
	data []byte
	crc  uint32
}

type repairedStore struct {
	dir   string
	limit int64
	mu    sync.Mutex
	// sizes is each kept article's file size, by the digest naming its file.
	sizes map[string]int64
	total int64
}

func repairedKey(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// openRepairedStore opens dir, creating it; nil when it can't.
func openRepairedStore(dir string, limit int64) *repairedStore {
	if dir == "" || os.MkdirAll(dir, 0o700) != nil {
		return nil
	}
	s := &repairedStore{dir: dir, limit: limit, sizes: make(map[string]int64)}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if len(e.Name()) != 64 {
			os.Remove(filepath.Join(dir, e.Name())) // An interrupted write.
			continue
		}
		s.sizes[e.Name()] = info.Size()
		s.total += info.Size()
	}
	return s
}

func (s *repairedStore) has(id string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.sizes[repairedKey(id)]
	return ok
}

func (s *repairedStore) count() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sizes)
}

func (s *repairedStore) put(a repairedArticle) error {
	if s == nil {
		return errRepairNoStore
	}
	var b bytes.Buffer
	b.Write(repairedMagic)
	for _, v := range []int64{a.meta.Part, a.meta.Total, a.meta.PartBegin, a.meta.PartSize, a.meta.FileSize} {
		binary.Write(&b, binary.LittleEndian, v)
	}
	binary.Write(&b, binary.LittleEndian, a.crc)
	for _, str := range []string{a.id, a.meta.FileName} {
		binary.Write(&b, binary.LittleEndian, uint16(min(len(str), 0xffff)))
		b.WriteString(str[:min(len(str), 0xffff)])
	}
	b.Write(a.data)
	key := repairedKey(a.id)
	path := filepath.Join(s.dir, key)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b.Bytes(), 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	s.mu.Lock()
	s.total += int64(b.Len()) - s.sizes[key]
	s.sizes[key] = int64(b.Len())
	s.mu.Unlock()
	s.evict(key)
	return nil
}

// evict removes the oldest articles past the limit, never keep.
func (s *repairedStore) evict(keep string) {
	s.mu.Lock()
	over := s.total > s.limit
	s.mu.Unlock()
	if !over {
		return
	}
	type entry struct {
		key string
		at  time.Time
	}
	entries, _ := os.ReadDir(s.dir)
	var all []entry
	for _, e := range entries {
		if info, err := e.Info(); err == nil && len(e.Name()) == 64 && e.Name() != keep {
			all = append(all, entry{e.Name(), info.ModTime()})
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].at.Before(all[j].at) })
	for _, e := range all {
		s.mu.Lock()
		if s.total <= s.limit {
			s.mu.Unlock()
			return
		}
		s.total -= s.sizes[e.key]
		delete(s.sizes, e.key)
		s.mu.Unlock()
		os.Remove(filepath.Join(s.dir, e.key))
	}
}

var errRepairedCorrupt = errors.New("kept repaired article is damaged")

func (s *repairedStore) get(id string) (*repairedArticle, error) {
	if !s.has(id) {
		return nil, os.ErrNotExist
	}
	key := repairedKey(id)
	raw, err := os.ReadFile(filepath.Join(s.dir, key))
	if err == nil {
		var a *repairedArticle
		if a, err = decodeRepaired(raw, id); err == nil {
			return a, nil
		}
	}
	// Gone or damaged: forget it, so the article is asked of providers again.
	s.mu.Lock()
	s.total -= s.sizes[key]
	delete(s.sizes, key)
	s.mu.Unlock()
	os.Remove(filepath.Join(s.dir, key))
	return nil, err
}

func decodeRepaired(raw []byte, id string) (*repairedArticle, error) {
	r := bytes.NewReader(raw)
	magic := make([]byte, len(repairedMagic))
	if _, err := io.ReadFull(r, magic); err != nil || !bytes.Equal(magic, repairedMagic) {
		return nil, errRepairedCorrupt
	}
	a := &repairedArticle{}
	for _, v := range []*int64{&a.meta.Part, &a.meta.Total, &a.meta.PartBegin, &a.meta.PartSize, &a.meta.FileSize} {
		if binary.Read(r, binary.LittleEndian, v) != nil {
			return nil, errRepairedCorrupt
		}
	}
	if binary.Read(r, binary.LittleEndian, &a.crc) != nil {
		return nil, errRepairedCorrupt
	}
	var strs [2]string
	for i := range strs {
		var n uint16
		if binary.Read(r, binary.LittleEndian, &n) != nil {
			return nil, errRepairedCorrupt
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, errRepairedCorrupt
		}
		strs[i] = string(b)
	}
	a.id, a.meta.FileName = strs[0], strs[1]
	a.data = raw[len(raw)-r.Len():]
	if a.id != id || int64(len(a.data)) != a.meta.PartSize || crc32.ChecksumIEEE(a.data) != a.crc {
		return nil, errRepairedCorrupt
	}
	return a, nil
}

// repairedClient serves kept articles before asking the providers.
type repairedClient struct {
	bodyClient
	local *repairedStore
}

func (c repairedClient) serve(id string, w io.Writer, meta []func(nntppool.YEncMeta)) (*nntppool.ArticleBody, bool) {
	if !c.local.has(id) {
		return nil, false
	}
	a, err := c.local.get(id)
	if err != nil {
		return nil, false
	}
	for _, m := range meta {
		m(a.meta)
	}
	if _, err := w.Write(a.data); err != nil {
		return nil, false
	}
	return &nntppool.ArticleBody{MessageID: id, BytesDecoded: len(a.data), Encoding: nntppool.EncodingYEnc, YEnc: a.meta,
		CRC: a.crc, ExpectedCRC: a.crc, CRCValid: true}, true
}

func (c repairedClient) BodyStream(ctx context.Context, id string, w io.Writer, meta ...func(nntppool.YEncMeta)) (*nntppool.ArticleBody, error) {
	if body, ok := c.serve(id, w, meta); ok {
		return body, nil
	}
	return c.bodyClient.BodyStream(ctx, id, w, meta...)
}

func (c repairedClient) BodyStreamPriority(ctx context.Context, id string, w io.Writer, meta ...func(nntppool.YEncMeta)) (*nntppool.ArticleBody, error) {
	if body, ok := c.serve(id, w, meta); ok {
		return body, nil
	}
	return c.bodyClient.BodyStreamPriority(ctx, id, w, meta...)
}
