//go:build !windows

package shell

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/pkg/cfg"
	"github.com/versent/saml2aws/v2/pkg/creds"
)

func TestNew(t *testing.T) {
	c, err := New(&cfg.IDPAccount{})
	require.NoError(t, err)
	require.NotNil(t, c)
}

func TestAuthenticate(t *testing.T) {
	c, err := New(&cfg.IDPAccount{})
	require.NoError(t, err)

	t.Run("returns stdout of the command", func(t *testing.T) {
		out, err := c.Authenticate(&creds.LoginDetails{URL: "printf 'PHNhbWw+'"})
		require.NoError(t, err)
		require.Equal(t, "PHNhbWw+", out)
	})

	t.Run("stderr is not part of the assertion", func(t *testing.T) {
		out, err := c.Authenticate(&creds.LoginDetails{URL: "echo noise >&2; printf assertion"})
		require.NoError(t, err)
		require.Equal(t, "assertion", out)
	})

	t.Run("non-zero exit is an error", func(t *testing.T) {
		out, err := c.Authenticate(&creds.LoginDetails{URL: "printf partial; exit 3"})
		require.Error(t, err)
		require.Equal(t, "partial", out)
	})
}

func TestValidate(t *testing.T) {
	c, err := New(&cfg.IDPAccount{})
	require.NoError(t, err)
	dir := t.TempDir()

	exe := filepath.Join(dir, "exe.sh")
	require.NoError(t, os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o700))
	plain := filepath.Join(dir, "plain.txt")
	require.NoError(t, os.WriteFile(plain, []byte("x"), 0o600))

	t.Run("empty url", func(t *testing.T) {
		err := c.Validate(&creds.LoginDetails{})
		require.EqualError(t, err, "Empty URL")
	})
	t.Run("missing file", func(t *testing.T) {
		err := c.Validate(&creds.LoginDetails{URL: filepath.Join(dir, "missing")})
		require.ErrorContains(t, err, "does not point to a valid executable")
	})
	t.Run("not executable", func(t *testing.T) {
		err := c.Validate(&creds.LoginDetails{URL: plain})
		require.ErrorContains(t, err, "does not point to a valid executable")
	})
	t.Run("executable", func(t *testing.T) {
		require.NoError(t, c.Validate(&creds.LoginDetails{URL: exe}))
	})
}
