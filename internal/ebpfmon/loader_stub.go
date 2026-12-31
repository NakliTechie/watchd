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

// RunWithOptions records proc_polling fallback in opts.Health and returns ErrUnsupportedOS on non-Linux hosts.
func RunWithOptions(_ context.Context, _ *hostmon.Monitor, opts RunOptions) error {
	if opts.Health != nil {
		opts.Health.SetActive(false, "proc_polling", ErrUnsupportedOS.Error())
	}
	return ErrUnsupportedOS
}
