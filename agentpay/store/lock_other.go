//go:build !unix

package store

import (
	"fmt"
	"os"
)

// fileLock on platforms without flock is an exclusive create lock file. A
// crash can leave it behind; the error names the file so an operator can
// remove it after confirming no store process is running.
type fileLock struct {
	path string
}

func acquireLock(path string) (*fileLock, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("store already open or stale lock file %s: %w", path, err)
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	return &fileLock{path: path}, nil
}

func (l *fileLock) release() error {
	if l.path == "" {
		return nil
	}
	err := os.Remove(l.path)
	l.path = ""
	return err
}
