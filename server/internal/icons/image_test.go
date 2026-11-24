package icons

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"testing"

	core "github.com/WayneNani/symbolon/core/icons"
)

func pngOf(t testing.TB, w, h int, c color.Color) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// pngHeader is a PNG signature and an IHDR chunk with a valid CRC that declares w × h pixels (and nothing else).
func pngHeader(w, h uint32) []byte {
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr, w)
	binary.BigEndian.PutUint32(ihdr[4:], h)
	ihdr[8], ihdr[9] = 8, 6 // 8-bit RGBA
	var b bytes.Buffer
	b.WriteString("\x89PNG\r\n\x1a\n")
	_ = binary.Write(&b, binary.BigEndian, uint32(len(ihdr)))
	chunk := append([]byte("IHDR"), ihdr...)
	b.Write(chunk)
	_ = binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(chunk))
	return b.Bytes()
}

func renderPixel(t *testing.T, b []byte, x, y int) color.NRGBA {
	t.Helper()
	out, err := Render(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := core.Canonical(out); err != nil {
		t.Fatal("not a canonical icon", err)
	}
	img, err := png.Decode(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	return color.NRGBAModel.Convert(img.At(x, y)).(color.NRGBA)
}

func TestRenderPNG(t *testing.T) {
	red := color.NRGBA{R: 255, A: 255}
	for _, side := range [][2]int{{1, 1}, {16, 16}, {64, 64}, {180, 180}, {1024, 3}, {3, 1024}} {
		if got := renderPixel(t, pngOf(t, side[0], side[1], red), 10, 50); got != red {
			t.Fatalf("%v: %v", side, got)
		}
	}
	// Shrinking averages: a 128 × 64 image, left half red, right half transparent blue, is 64 × 64 of half-way
	// pixels only where two source pixels meet; here every target pixel covers one red or one blue column pair.
	img := image.NewNRGBA(image.Rect(0, 0, 128, 128))
	for y := range 128 {
		for x := range 128 {
			if x%2 == 0 {
				img.Set(x, y, color.NRGBA{R: 255, A: 255})
			} else {
				img.Set(x, y, color.NRGBA{B: 255, A: 0})
			}
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	if got := renderPixel(t, buf.Bytes(), 5, 5); got.R != 255 || got.A < 126 || got.A > 128 || got.B != 0 {
		t.Fatalf("mean %v", got)
	}
	// Limits: the header is checked before the pixels are allocated.
	for name, b := range map[string][]byte{
		"huge":      pngHeader(100000, 100000),
		"wide":      pngHeader(MaxSide+1, 1),
		"tall":      pngHeader(1, MaxSide+1),
		"corrupt":   append(pngHeader(16, 16), 1, 2, 3),
		"signature": []byte("\x89PNG\r\n\x1a\n"),
	} {
		if _, err := Render(b); !errors.Is(err, errNoImage) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := testing.AllocsPerRun(1, func() { _, _ = decodePNG(pngHeader(100000, 100000), MaxSide) }); n > 20 {
		t.Fatalf("%v allocations for a huge header", n)
	}
	// A compressible 1024 × 1024 image ("zlib bomb" within the limit) renders.
	if got := renderPixel(t, pngOf(t, 1024, 1024, color.NRGBA{G: 255, A: 255}), 0, 0); got.G != 255 {
		t.Fatal(got)
	}
	if inRange(0, 5) || !inRange(5, 5) || inRange(6, 5) {
		t.Fatal("inRange")
	}
}

func TestRenderRefusesOtherTypes(t *testing.T) {
	for name, b := range map[string][]byte{
		"empty":  nil,
		"svg":    []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`),
		"html":   []byte("<!doctype html><html></html>"),
		"gif":    []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;"),
		"jpeg":   {0xff, 0xd8, 0xff, 0xe0, 0, 0x10, 'J', 'F', 'I', 'F'},
		"webp":   []byte("RIFF\x10\x00\x00\x00WEBPVP8 "),
		"bmp":    []byte("BM\x00\x00\x00\x00"),
		"cursor": {0, 0, 2, 0, 1, 0},
	} {
		if _, err := Render(b); !errors.Is(err, errNoImage) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// icoEntryData is the data of one ICO entry with the side recorded in the directory (256 is written as 0).
type icoEntryData struct {
	side int
	data []byte
}

func icoFile(entries ...icoEntryData) []byte {
	var dir, data bytes.Buffer
	off := icoHeader + len(entries)*icoEntry
	for _, e := range entries {
		side := byte(e.side)
		if e.side == 256 {
			side = 0
		}
		dir.Write([]byte{side, side, 0, 0, 1, 0, 32, 0})
		_ = binary.Write(&dir, binary.LittleEndian, uint32(len(e.data)))
		_ = binary.Write(&dir, binary.LittleEndian, uint32(off+data.Len()))
		data.Write(e.data)
	}
	out := []byte{0, 0, 1, 0}
	out = binary.LittleEndian.AppendUint16(out, uint16(len(entries)))
	return append(append(out, dir.Bytes()...), data.Bytes()...)
}

// dibSpec describes a DIB to build: pixels as palette indices or colours, and the mask (true = transparent).
type dibSpec struct {
	w, h, bpp, colors int
	pal               []color.NRGBA
	px                func(x, y int) uint32 // index, or 0xAARRGGBB for 24/32 bpp
	mask              func(x, y int) bool
	header            func(h []byte)
}

func (s dibSpec) build() []byte {
	h := make([]byte, dibHeader)
	le := binary.LittleEndian
	le.PutUint32(h, dibHeader)
	le.PutUint32(h[4:], uint32(s.w))
	le.PutUint32(h[8:], uint32(2*s.h))
	le.PutUint16(h[12:], 1)
	le.PutUint16(h[14:], uint16(s.bpp))
	le.PutUint32(h[32:], uint32(s.colors))
	if s.header != nil {
		s.header(h)
	}
	b := bytes.NewBuffer(h)
	for _, c := range s.pal {
		b.Write([]byte{c.B, c.G, c.R, 0})
	}
	xorStride := (s.w*s.bpp + 31) / 32 * 4
	andStride := (s.w + 31) / 32 * 4
	for y := s.h - 1; y >= 0; y-- {
		row := make([]byte, xorStride)
		for x := range s.w {
			v := s.px(x, y)
			switch s.bpp {
			case 32:
				le.PutUint32(row[x*4:], v)
			case 24:
				row[x*3], row[x*3+1], row[x*3+2] = byte(v), byte(v>>8), byte(v>>16)
			default:
				per := 8 / s.bpp
				row[x/per] |= byte(v) << (8 - s.bpp - (x%per)*s.bpp)
			}
		}
		b.Write(row)
	}
	for y := s.h - 1; y >= 0; y-- {
		row := make([]byte, andStride)
		for x := range s.w {
			if s.mask != nil && s.mask(x, y) {
				row[x/8] |= 0x80 >> (x % 8)
			}
		}
		b.Write(row)
	}
	return b.Bytes()
}

func TestDIB(t *testing.T) {
	red, blue := color.NRGBA{R: 255, A: 255}, color.NRGBA{B: 255, A: 255}
	leftHalf := func(x, _ int) bool { return x < 8 }
	leftTwo := func(x, _ int) bool { return x < 2 }
	for _, bpp := range []int{1, 4, 8} {
		s := dibSpec{w: 16, h: 16, bpp: bpp, colors: 2, pal: []color.NRGBA{red, blue},
			px: func(x, _ int) uint32 { return uint32(x % 2) }, mask: leftHalf}
		d, err := decodeDIB(s.build())
		if err != nil {
			t.Fatal(bpp, err)
		}
		if got := d.At(9, 3); color.NRGBAModel.Convert(got) != blue {
			t.Fatalf("%d bpp: %v", bpp, got)
		}
		if _, _, _, a := d.At(2, 3).RGBA(); a != 0 {
			t.Fatalf("%d bpp: masked pixel visible", bpp)
		}
	}
	// An index beyond a short palette is black; colors 0 means 2^bpp.
	short := dibSpec{w: 8, h: 8, bpp: 4, colors: 1, pal: []color.NRGBA{red}, px: func(x, _ int) uint32 { return uint32(x) }}
	d, err := decodeDIB(short.build())
	if err != nil {
		t.Fatal(err)
	}
	if color.NRGBAModel.Convert(d.At(0, 0)) != red || color.NRGBAModel.Convert(d.At(3, 0)) != (color.NRGBA{A: 255}) {
		t.Fatal("palette")
	}
	// 24 bpp with mask; 32 bpp with alpha (mask ignored); 32 bpp without alpha (mask used).
	s24 := dibSpec{w: 5, h: 3, bpp: 24, px: func(int, int) uint32 { return 0x00ff00 }, mask: leftTwo}
	if d, err := decodeDIB(s24.build()); err != nil || color.NRGBAModel.Convert(d.At(4, 2)) != (color.NRGBA{G: 255, A: 255}) {
		t.Fatal(err)
	}
	s32 := dibSpec{w: 4, h: 4, bpp: 32, px: func(x, _ int) uint32 { return uint32(x*60)<<24 | 0x0000ff }, mask: leftTwo}
	if d, err := decodeDIB(s32.build()); err != nil || color.NRGBAModel.Convert(d.At(2, 1)) != (color.NRGBA{B: 255, A: 120}) {
		t.Fatal(err)
	}
	s32.px = func(int, int) uint32 { return 0x0000ff }
	if d, err := decodeDIB(s32.build()); err != nil || color.NRGBAModel.Convert(d.At(1, 1)) != (color.NRGBA{B: 255}) ||
		color.NRGBAModel.Convert(d.At(3, 1)) != (color.NRGBA{B: 255, A: 255}) {
		t.Fatal("32 bpp without alpha")
	}
	ok := dibSpec{w: 8, h: 8, bpp: 8, colors: 2, pal: []color.NRGBA{red, blue}, px: func(int, int) uint32 { return 1 }}
	if _, err := parseDIB(ok.build()); err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	bad := map[string]func(h []byte){
		"size":        func(h []byte) { le.PutUint32(h, 12) },
		"width 0":     func(h []byte) { le.PutUint32(h[4:], 0) },
		"width 257":   func(h []byte) { le.PutUint32(h[4:], 257) },
		"width neg":   func(h []byte) { le.PutUint32(h[4:], 0xffffff00) },
		"height odd":  func(h []byte) { le.PutUint32(h[8:], 15) },
		"height 0":    func(h []byte) { le.PutUint32(h[8:], 0) },
		"height 514":  func(h []byte) { le.PutUint32(h[8:], 514) },
		"top-down":    func(h []byte) { le.PutUint32(h[8:], uint32(0xfffffff0)) },
		"planes":      func(h []byte) { le.PutUint16(h[12:], 2) },
		"bpp 16":      func(h []byte) { le.PutUint16(h[14:], 16) },
		"compression": func(h []byte) { le.PutUint32(h[16:], 1) },
		"colors":      func(h []byte) { le.PutUint32(h[32:], 257) },
		"huge":        func(h []byte) { le.PutUint32(h[4:], 256); le.PutUint32(h[8:], 512) },
	}
	for name, mod := range bad {
		s := ok
		s.header = mod
		if _, err := decodeDIB(s.build()); !errors.Is(err, errNoImage) {
			t.Errorf("%s: %v", name, err)
		}
	}
	b := ok.build()
	if _, err := parseDIB(b[:len(b)-1]); !errors.Is(err, errNoImage) {
		t.Fatal("short data")
	}
	if _, err := parseDIB(b[:dibHeader-1]); !errors.Is(err, errNoImage) {
		t.Fatal("short header")
	}
	s24.colors = 1
	if _, err := parseDIB(s24.build()); !errors.Is(err, errNoImage) {
		t.Fatal("palette above 8 bpp")
	}
}

func TestICO(t *testing.T) {
	green := color.NRGBA{G: 255, A: 255}
	solid := func(side int, c uint32) []byte {
		return dibSpec{w: side, h: side, bpp: 32, px: func(int, int) uint32 { return c }}.build()
	}
	// The entry closest to 64: 48 among {16, 32, 48}; 64 among {16, 256, 64, 128}; 256 written as 0.
	f := icoFile(icoEntryData{16, solid(16, 0xffff0000)}, icoEntryData{48, solid(48, 0xff00ff00)},
		icoEntryData{32, solid(32, 0xff0000ff)})
	if got := renderPixel(t, f, 30, 30); got != green {
		t.Fatal("chose", got)
	}
	f = icoFile(icoEntryData{16, solid(16, 0xffff0000)}, icoEntryData{256, solid(256, 0xff0000ff)},
		icoEntryData{64, solid(64, 0xff00ff00)}, icoEntryData{128, solid(128, 0xff0000ff)})
	if got := renderPixel(t, f, 30, 30); got != green {
		t.Fatal("chose", got)
	}
	f = icoFile(icoEntryData{256, solid(256, 0xff00ff00)}, icoEntryData{16, solid(16, 0xffff0000)})
	if got := renderPixel(t, f, 30, 30); got != green {
		t.Fatal("chose", got)
	}
	// A PNG entry, and its own size limit.
	if got := renderPixel(t, icoFile(icoEntryData{32, pngOf(t, 32, 32, green)}), 1, 1); got != green {
		t.Fatal(got)
	}
	big := icoFile(icoEntryData{256, pngOf(t, 257, 257, green)})
	bad := map[string][]byte{
		"magic only":  {0, 0, 1, 0},
		"no entries":  icoFile(),
		"too many":    append([]byte{0, 0, 1, 0, 33, 0}, make([]byte, 33*icoEntry)...),
		"short dir":   []byte{0, 0, 1, 0, 2, 0, 1, 2, 3},
		"png too big": big,
	}
	outside := icoFile(icoEntryData{16, solid(16, 0)})
	binary.LittleEndian.PutUint32(outside[icoHeader+12:], uint32(len(outside)))
	bad["outside"] = outside
	empty := icoFile(icoEntryData{16, solid(16, 0)})
	binary.LittleEndian.PutUint32(empty[icoHeader+8:], 0)
	bad["empty entry"] = empty
	huge := icoFile(icoEntryData{16, solid(16, 0)})
	binary.LittleEndian.PutUint32(huge[icoHeader+8:], 0xffffffff)
	binary.LittleEndian.PutUint32(huge[icoHeader+12:], 0xffffffff)
	bad["huge range"] = huge
	for name, b := range bad {
		if _, err := Render(b); !errors.Is(err, errNoImage) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// better: none, both below, both above, one each side.
	cases := []struct {
		d, best int
		want    bool
	}{{16, 32, false}, {48, 32, true}, {64, 128, true}, {128, 64, false}, {32, 64, false}, {64, 32, true}}
	for _, c := range cases {
		if got := better(icoDir{side: c.d}, &icoDir{side: c.best}); got != c.want {
			t.Errorf("better(%d, %d) = %v", c.d, c.best, got)
		}
	}
}
