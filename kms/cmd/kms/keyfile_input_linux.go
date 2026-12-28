//go:build linux

package main

import (
	"os"
	"syscall"
)

// Opening with O_NONBLOCK prevents a FIFO replacement from hanging before
// the descriptor type and identity can be inspected.
func openKeyfileRead(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
