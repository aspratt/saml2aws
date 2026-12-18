//go:build !windows
// +build !windows

package awsconfig

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestFileLockExclusivity(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "locktest")
	assert.NoError(t, err)
	defer os.Remove(tmpFile.Name())
	tmpFile.Close()

	lock1, err := newFileLock(tmpFile.Name())
	assert.NoError(t, err)

	err = lock1.Lock()
	assert.NoError(t, err)

	// Try to acquire a second lock in a goroutine — it should block
	var mu sync.Mutex
	var wg sync.WaitGroup
	acquired := false

	wg.Add(1)
	go func() {
		defer wg.Done()
		lock2, err := newFileLock(tmpFile.Name())
		if err != nil {
			return
		}
		_ = lock2.Lock()
		mu.Lock()
		acquired = true
		mu.Unlock()
		_ = lock2.Unlock()
	}()

	// Give the goroutine time to attempt the lock
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	assert.False(t, acquired, "second lock should be blocked while first is held")
	mu.Unlock()

	// Release first lock
	err = lock1.Unlock()
	assert.NoError(t, err)

	// Wait for second lock goroutine to acquire and release
	wg.Wait()
	mu.Lock()
	assert.True(t, acquired, "second lock should acquire after first is released")
	mu.Unlock()

	// Clean up lock file
	os.Remove(lockFilePath(tmpFile.Name()))
}

func TestFileLockRetriesEINTR(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "credentials")
	lock, err := newFileLock(filename)
	require.NoError(t, err)
	defer func() { _ = lock.Unlock() }()

	orig := flockFn
	t.Cleanup(func() { flockFn = orig })

	attempts := 0
	flockFn = func(fd int, how int) error {
		if how == unix.LOCK_EX {
			attempts++
			if attempts < 3 {
				return unix.EINTR
			}
		}
		return orig(fd, how)
	}

	require.NoError(t, lock.Lock())
	assert.Equal(t, 3, attempts)
}

func TestSaveClosesLockFDOnLockError(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "credentials")

	orig := flockFn
	t.Cleanup(func() { flockFn = orig })

	var lockedFD int
	flockFn = func(fd int, how int) error {
		lockedFD = fd
		return unix.EACCES
	}

	p := &CredentialsProvider{Filename: filename, Profile: "saml"}
	err := p.Save(&AWSCredentials{AWSAccessKey: "k", AWSSecretKey: "s"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "unable to acquire credentials file lock")

	// Verify the file descriptor was closed by Save when Lock failed.
	_, fcntlErr := unix.FcntlInt(uintptr(lockedFD), unix.F_GETFD, 0)
	assert.ErrorIs(t, fcntlErr, unix.EBADF)
}
