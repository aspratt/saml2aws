//go:build !windows
// +build !windows

package awsconfig

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

var flockFn = unix.Flock

type unixFileLock struct {
	f *os.File
}

func newFileLock(path string) (fileLock, error) {
	f, err := os.OpenFile(lockFilePath(path), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	return &unixFileLock{f: f}, nil
}

func (l *unixFileLock) Lock() error {
	for {
		err := flockFn(int(l.f.Fd()), unix.LOCK_EX)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func (l *unixFileLock) Unlock() error {
	defer l.f.Close()
	return flockFn(int(l.f.Fd()), unix.LOCK_UN)
}

func (l *unixFileLock) Close() error {
	return l.f.Close()
}
