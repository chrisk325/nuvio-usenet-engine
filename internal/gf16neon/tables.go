package gf16neon

// Tables are a constant's products with each value of each nibble of a word,
// from the lowest nibble: the products' 16 low bytes, then their high ones.
type Tables [128]byte

// NewTables takes the constant's products with every low byte and, shifted into
// place, every high byte.
func NewTables(lo, hi *[256]uint16) *Tables {
	t := new(Tables)
	for v := range 16 {
		for nibble, p := range [4]uint16{lo[v], lo[v<<4], hi[v], hi[v<<4]} {
			t[32*nibble+v] = byte(p)
			t[32*nibble+16+v] = byte(p >> 8)
		}
	}
	return t
}
