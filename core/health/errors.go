package health

import "errors"

var (
	// ErrRange is an invalid, oversized or empty response of the range service (HE-18…HE-20).
	ErrRange = errors.New("health: invalid breach-check response")
	// ErrSites is an invalid site list or one whose hash does not match the pin (HE-30, HE-31).
	ErrSites = errors.New("health: invalid site list")
	// ErrInvalid is an invalid argument (a state key of the wrong size).
	ErrInvalid = errors.New("health: invalid argument")
)
