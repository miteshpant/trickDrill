package shield

import "io/fs"

// ID is not needed here.
func ID(fs.FileInfo) uint64 { return 0 }

func names(fs.FileInfo) uint64 { return 1 }
