//go:build !linux

package main

import "os"

// Portable fallback: caller checks path type and descriptor identity.
// A trusted, stable local directory is still required.
func openKeyfileRead(path string) (*os.File, error) {
	return os.Open(path)
}
