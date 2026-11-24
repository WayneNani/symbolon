package icons

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/png"

	core "github.com/WayneNani/symbolon/core/icons"
)

// Image handling of spec/19 IC-27: the type from the first bytes only, PNG and ICO (PNG or DIB entries), limits
// checked before anything is allocated, decoding with the standard library or the small DIB reader below, scaling to
// core.Size and the canonical encoding of core/icons. Nothing of the original file survives.

// Limits of IC-27.
const (
	// MaxSide is the largest width or height of a PNG file.
	MaxSide = 1024
	// maxICOSide is the largest width or height of an ICO entry.
	maxICOSide = 256
	// maxICOEntries is the largest number of ICO directory entries.
	maxICOEntries = 32

	icoHeader   = 6
	icoEntry    = 16
	dibHeader   = 40
	biRGB       = 0
	targetSide  = core.Size
	paletteSize = 4
)

// errNoImage: the bytes are no image this service renders (IC-27).
var errNoImage = errors.New("icons: not a supported image")

// icoMagic starts an ICO file: reserved 0, type 1 (icon).
var icoMagic = []byte{0, 0, 1, 0}

// Render turns a fetched body into the canonical icon PNG, or errNoImage.
func Render(b []byte) ([]byte, error) {
	img, err := decode(b)
	if err != nil {
		return nil, err
	}
	return core.Encode(scale(img)), nil
}

func decode(b []byte) (image.Image, error) {
	if core.IsPNG(b) {
		return decodePNG(b, MaxSide)
	}
	if bytes.HasPrefix(b, icoMagic) {
		return decodeICO(b)
	}
	return nil, errNoImage
}

// decodePNG decodes a PNG whose header names 1…maxSide pixels in each direction; the header is read first.
func decodePNG(b []byte, maxSide int) (image.Image, error) {
	cfg, err := png.DecodeConfig(bytes.NewReader(b))
	if err != nil {
		return nil, errNoImage
	}
	if !inRange(cfg.Width, maxSide) {
		return nil, errNoImage
	}
	if !inRange(cfg.Height, maxSide) {
		return nil, errNoImage
	}
	img, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		return nil, errNoImage
	}
	return img, nil
}

func inRange(v, hi int) bool {
	if v < 1 {
		return false
	}
	return v <= hi
}

// icoDir is one ICO directory entry.
type icoDir struct {
	side   int // width, 0 in the file meaning 256
	offset int
	size   int
}

// decodeICO reads the directory (1…32 entries, each inside the file), picks the entry closest to the target size
// (the smallest of at least targetSide pixels, else the largest) and decodes it as PNG or DIB.
func decodeICO(b []byte) (image.Image, error) {
	if len(b) < icoHeader {
		return nil, errNoImage // the magic alone, without the entry count
	}
	n := int(binary.LittleEndian.Uint16(b[4:]))
	if !inRange(n, maxICOEntries) {
		return nil, errNoImage
	}
	if len(b) < icoHeader+n*icoEntry {
		return nil, errNoImage
	}
	var best *icoDir
	for i := range n {
		e := b[icoHeader+i*icoEntry:]
		d := icoDir{side: int(e[0]), size: int(binary.LittleEndian.Uint32(e[8:])),
			offset: int(binary.LittleEndian.Uint32(e[12:]))}
		if d.side == 0 {
			d.side = maxICOSide
		}
		if !within(d, len(b)) {
			return nil, errNoImage
		}
		if better(d, best) {
			best = &d
		}
	}
	data := b[best.offset : best.offset+best.size]
	if core.IsPNG(data) {
		return decodePNG(data, maxICOSide)
	}
	return decodeDIB(data)
}

// within reports whether an entry's data range is non-empty and inside a file of n bytes (sizes are at most 2^32,
// so the sum cannot overflow an int on 64-bit platforms).
func within(d icoDir, n int) bool {
	if d.size < 1 {
		return false
	}
	return d.offset+d.size <= n
}

// better reports whether d is a better entry than best: any entry beats none; among entries of at least
// targetSide the smaller wins, otherwise the larger.
func better(d icoDir, best *icoDir) bool {
	if best == nil {
		return true
	}
	if best.side < targetSide {
		return d.side > best.side
	}
	if d.side < targetSide {
		return false
	}
	return d.side < best.side
}

// dib is the checked header of a DIB in an ICO entry.
type dib struct {
	w, h, bpp, colors int
	xorStride         int
	andStride         int
}

// parseDIB checks a BITMAPINFOHEADER (IC-27): size 40, width 1…256, height 2·h with h 1…256, one plane, 1, 4, 8, 24
// or 32 bits per pixel, BI_RGB, at most 2^bpp palette colours (none above 8 bpp), and data long enough for the
// palette, the XOR rows and the AND rows. Everything is computed and checked before pixels are allocated.
func parseDIB(b []byte) (dib, error) {
	if len(b) < dibHeader {
		return dib{}, errNoImage
	}
	le := binary.LittleEndian
	if le.Uint32(b) != dibHeader {
		return dib{}, errNoImage
	}
	w := int(int32(le.Uint32(b[4:])))  //nolint:gosec // G115: a signed field of the format
	h2 := int(int32(le.Uint32(b[8:]))) //nolint:gosec // G115: a signed field of the format
	planes := le.Uint16(b[12:])
	d := dib{w: w, h: h2 / 2, bpp: int(le.Uint16(b[14:]))}
	if !inRange(w, maxICOSide) {
		return dib{}, errNoImage
	}
	if h2%2 != 0 {
		return dib{}, errNoImage
	}
	if !inRange(d.h, maxICOSide) {
		return dib{}, errNoImage
	}
	if planes != 1 {
		return dib{}, errNoImage
	}
	if le.Uint32(b[16:]) != biRGB {
		return dib{}, errNoImage
	}
	maxColors, ok := map[int]int{1: 2, 4: 16, 8: 256, 24: 0, 32: 0}[d.bpp]
	if !ok {
		return dib{}, errNoImage
	}
	d.colors = int(le.Uint32(b[32:]))
	if d.colors == 0 {
		d.colors = maxColors
	}
	if d.colors > maxColors {
		return dib{}, errNoImage
	}
	d.xorStride = (d.w*d.bpp + 31) / 32 * 4
	d.andStride = (d.w + 31) / 32 * 4
	if len(b) < d.need() {
		return dib{}, errNoImage
	}
	return d, nil
}

func (d dib) need() int {
	return dibHeader + d.colors*paletteSize + (d.xorStride+d.andStride)*d.h
}

// decodeDIB reads the pixels of a checked DIB: rows bottom-up, BGR(A) or palette indices, and the AND mask (1 =
// transparent). A 32-bit image whose alpha channel is zero everywhere takes its transparency from the mask.
func decodeDIB(b []byte) (image.Image, error) {
	d, err := parseDIB(b)
	if err != nil {
		return nil, err
	}
	pal := make([]color.NRGBA, d.colors)
	for i := range pal {
		p := b[dibHeader+i*paletteSize:]
		pal[i] = color.NRGBA{R: p[2], G: p[1], B: p[0], A: 0xff}
	}
	xor := b[dibHeader+d.colors*paletteSize:]
	and := xor[d.xorStride*d.h:]
	img := image.NewNRGBA(image.Rect(0, 0, d.w, d.h))
	alpha := false
	for y := range d.h {
		row := xor[(d.h-1-y)*d.xorStride:]
		for x := range d.w {
			c := d.pixel(row, x, pal)
			if c.A != 0 {
				alpha = true
			}
			img.SetNRGBA(x, y, c)
		}
	}
	if d.bpp == 32 {
		if alpha {
			return img, nil
		}
	}
	for y := range d.h {
		mask := and[(d.h-1-y)*d.andStride:]
		for x := range d.w {
			c := img.NRGBAAt(x, y)
			c.A = 0xff
			if mask[x/8]&(0x80>>(x%8)) != 0 {
				c.A = 0
			}
			img.SetNRGBA(x, y, c)
		}
	}
	return img, nil
}

// pixel returns pixel x of a row. Palette indices beyond the palette are black (the file may name fewer colours).
func (d dib) pixel(row []byte, x int, pal []color.NRGBA) color.NRGBA {
	switch d.bpp {
	case 32:
		p := row[x*4:]
		return color.NRGBA{R: p[2], G: p[1], B: p[0], A: p[3]}
	case 24:
		p := row[x*3:]
		return color.NRGBA{R: p[2], G: p[1], B: p[0]}
	}
	perByte := 8 / d.bpp
	shift := uint(8 - d.bpp - (x%perByte)*d.bpp) //nolint:gosec // G115: 0…7
	idx := int(row[x/perByte]>>shift) & (1<<d.bpp - 1)
	if idx >= len(pal) {
		return color.NRGBA{}
	}
	c := pal[idx]
	c.A = 0
	return c
}

// scale draws img into a targetSide × targetSide image: the mean of the premultiplied colours of each target
// pixel's source area when shrinking, the nearest source pixel when enlarging.
func scale(img image.Image) *image.NRGBA {
	r := img.Bounds()
	w, h := r.Dx(), r.Dy()
	dst := image.NewNRGBA(image.Rect(0, 0, targetSide, targetSide))
	for dy := range targetSide {
		y0 := dy * h / targetSide
		y1 := max(y0+1, (dy+1)*h/targetSide)
		for dx := range targetSide {
			x0 := dx * w / targetSide
			x1 := max(x0+1, (dx+1)*w/targetSide)
			dst.SetNRGBA(dx, dy, mean(img, r.Min, x0, x1, y0, y1))
		}
	}
	return dst
}

// mean averages the premultiplied colours of the source area [x0, x1) × [y0, y1) (relative to origin).
func mean(img image.Image, origin image.Point, x0, x1, y0, y1 int) color.NRGBA {
	var sr, sg, sb, sa uint64
	for y := y0; y < y1; y++ {
		for x := x0; x < x1; x++ {
			r, g, b, a := img.At(origin.X+x, origin.Y+y).RGBA()
			sr, sg, sb, sa = sr+uint64(r), sg+uint64(g), sb+uint64(b), sa+uint64(a)
		}
	}
	n := uint64((x1 - x0) * (y1 - y0))                                                                    //nolint:gosec // G115: a positive area
	return color.NRGBAModel.Convert(color.RGBA64{R: uint16(sr / n), G: uint16(sg / n), B: uint16(sb / n), //nolint:gosec // G115: means of 16-bit values
		A: uint16(sa / n)}).(color.NRGBA) //nolint:gosec // G115: means of 16-bit values
}
