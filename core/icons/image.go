package icons

import (
	"bytes"
	"errors"
	"image"
	"image/draw"
	"image/png"
)

// Image limits (IC-10, IC-27).
const (
	// Size is the width and height of every icon in pixels.
	Size = 64
	// MaxPNG bounds an icon's PNG (a 64 × 64 RGBA image needs about 16.5 KiB even when incompressible).
	MaxPNG = 20 << 10
)

// ErrImage is an icon outside IC-10: too large, not a PNG, not Size × Size, or not decodable.
var ErrImage = errors.New("icons: invalid icon image")

// pngSignature starts every PNG file.
var pngSignature = []byte("\x89PNG\r\n\x1a\n")

// IsPNG reports whether b starts with the PNG signature (type sniffing of IC-27).
func IsPNG(b []byte) bool { return bytes.HasPrefix(b, pngSignature) }

// Canonical checks an icon received from the service (IC-10) and returns the client's own encoding of its pixels:
// at most MaxPNG bytes, a PNG header (signature and IHDR) of exactly Size × Size pixels according to the header (checked before the
// pixels are decoded), a successful decode with image/png, then Encode.
func Canonical(b []byte) ([]byte, error) {
	if len(b) > MaxPNG {
		return nil, ErrImage
	}
	cfg, _ := png.DecodeConfig(bytes.NewReader(b)) // checks the signature; a failure leaves 0 × 0, refused below
	if cfg.Width != Size {
		return nil, ErrImage
	}
	if cfg.Height != Size {
		return nil, ErrImage
	}
	img, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		return nil, ErrImage
	}
	return Encode(img), nil
}

// Encode returns the canonical PNG of an icon: the pixels of img's top-left Size × Size area (img is Size × Size
// wherever this package or the service calls it) drawn into a fresh 8-bit non-premultiplied RGBA buffer and encoded
// with image/png at the best compression. Nothing of an original file (chunks, metadata, palettes) survives.
func Encode(img image.Image) []byte {
	dst := image.NewNRGBA(image.Rect(0, 0, Size, Size))
	draw.Draw(dst, dst.Bounds(), img, img.Bounds().Min, draw.Src)
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	_ = enc.Encode(&buf, dst) // an in-memory NRGBA image always encodes
	return buf.Bytes()
}
