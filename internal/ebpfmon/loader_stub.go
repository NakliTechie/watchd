//go:build !linux

package ebpfmon

import (
	"context"

	"github.com/atrium-solutions/watchd/internal/hostmon"
)

// Run returns ErrUnsupportedOS on non-Linux hosts so watchd falls back to /proc polling.
func Run(_ context.Context, _ *hostmon.Monitor) error {
	return ErrUnsupportedOS
}
