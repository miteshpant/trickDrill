//go:build !windows

package netwatch

func windows([]int) ([]Socket, error) { return nil, nil }
