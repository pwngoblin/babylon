//go:build !unix

package dbmaint

import "errors"

// FreeBytes is not implemented off unix; the caller must pass --skip-space-check.
func FreeBytes(dir string) (uint64, error) { return 0, errors.New("not supported on this platform") }
