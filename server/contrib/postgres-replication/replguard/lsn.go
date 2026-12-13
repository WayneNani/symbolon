package replguard

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// LSN is a Postgres write-ahead log position (pg_lsn) as a byte offset. Zero is the invalid position.
type LSN uint64

// ErrLSN reports text that is not a pg_lsn ("X/Y", two hex numbers of at most 32 bits).
var ErrLSN = errors.New("replguard: malformed LSN")

// ParseLSN reads the text form of a pg_lsn, e.g. "0/3000060".
func ParseLSN(s string) (LSN, error) {
	hi, lo, _ := strings.Cut(s, "/") // without "/", lo is "" and fails below
	h, err := strconv.ParseUint(hi, 16, 32)
	if err != nil {
		return 0, ErrLSN
	}
	l, err := strconv.ParseUint(lo, 16, 32)
	if err != nil {
		return 0, ErrLSN
	}
	return LSN(h<<32 | l), nil
}

// String returns the text form Postgres uses, e.g. "0/3000060".
func (l LSN) String() string { return fmt.Sprintf("%X/%X", uint64(l)>>32, uint64(l)&0xFFFFFFFF) }
