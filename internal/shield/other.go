//go:build !darwin && !(linux && (amd64 || arm64))

package shield

import (
	"errors"
	"net/url"

	"github.com/miteshpant/trickdrill/internal/traffic"
)

var systemDirs []string

// Result is what happened.
type Result struct {
	Code    int
	Lines   []traffic.Line
	Removed []string
	Cut     string
}

// Inside does nothing here.
func Inside() {}

// Possible says why this system cannot hold an agent.
func Possible() error {
	return errors.New("this system is not supported yet: the shield cannot hold an agent here, and does not pretend to")
}

// Run refuses.
func Run(Plan, Agent, Gate, func(*url.URL) (*url.URL, error), []string, func() string) (Result, error) {
	return Result{}, Possible()
}
