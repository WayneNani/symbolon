package ctap

import "encoding/binary"

// FIDO usage page and the CTAPHID usage (CTAP 2.1 §11.2.8.1).
const (
	usagePageFIDO = 0xf1d0
	usageCTAPHID  = 0x01
)

// HID report descriptor item prefixes without the size bits (HID 1.11 §6.2.2.2).
const (
	itemUsagePage = 0x04 // global, tag 0
	itemUsage     = 0x08 // local, tag 0
	itemLong      = 0xfe
)

// IsFIDO reports whether a HID report descriptor declares the FIDO usage page 0xF1D0 with usage 0x01 (SK-2). The
// descriptor comes from the kernel but describes whatever the device claims, so the walk stops at a truncated item.
func IsFIDO(desc []byte) bool {
	page := uint32(0)
	for i := 0; i < len(desc); {
		b := desc[i]
		if b == itemLong {
			if i+1 >= len(desc) {
				return false
			}
			i += 3 + int(desc[i+1])
			continue
		}
		size := int(b & 0x03)
		if size == 3 {
			size = 4
		}
		if i+1+size > len(desc) {
			return false
		}
		v := itemValue(desc[i+1 : i+1+size])
		switch b & 0xfc {
		case itemUsagePage:
			page = v
		case itemUsage:
			if fidoUsage(page, v, size) {
				return true
			}
		}
		i += 1 + size
	}
	return false
}

// fidoUsage reports the CTAPHID usage: an extended 4-byte usage (page << 16 | id) or an id on the FIDO page.
func fidoUsage(page, v uint32, size int) bool {
	if size == 4 {
		return v == usagePageFIDO<<16|usageCTAPHID
	}
	if page != usagePageFIDO {
		return false
	}
	return v == usageCTAPHID
}

// itemValue is the little-endian value of 0, 1, 2 or 4 data bytes.
func itemValue(b []byte) uint32 {
	var buf [4]byte
	copy(buf[:], b)
	return binary.LittleEndian.Uint32(buf[:])
}
