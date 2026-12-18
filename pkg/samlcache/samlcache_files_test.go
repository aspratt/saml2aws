//go:build !windows

package samlcache

import (
	b64 "encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	homedir "github.com/mitchellh/go-homedir"
	"github.com/stretchr/testify/require"
)

// useHome points the user's home at a temp dir for the test. go-homedir caches
// its first lookup, so the cache is switched off for the duration.
func useHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	prev := homedir.DisableCache
	homedir.DisableCache = true
	t.Cleanup(func() { homedir.DisableCache = prev })
	return home
}

// assertionFile writes a base64 assertion issued now and expiring at expiry
// into dir and returns its path.
func assertionFile(t *testing.T, dir string, issued, expiry time.Time) string {
	t.Helper()
	tmp, err := templateIssuedAssertion(issued, expiry)
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Remove(tmp) })
	raw, err := os.ReadFile(tmp)
	require.NoError(t, err)
	dst := filepath.Join(dir, "assertion")
	require.NoError(t, os.WriteFile(dst, raw, 0o600))
	return dst
}

func TestResolveSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	require.NoError(t, os.WriteFile(target, []byte("x"), 0o600))

	t.Run("regular file is returned unchanged", func(t *testing.T) {
		got, err := resolveSymlink(target)
		require.NoError(t, err)
		resolved, _ := filepath.EvalSymlinks(target)
		require.Equal(t, resolved, got)
	})

	t.Run("missing file returns the name it was given", func(t *testing.T) {
		missing := filepath.Join(dir, "nope")
		got, err := resolveSymlink(missing)
		require.NoError(t, err)
		require.Equal(t, missing, got)
	})

	t.Run("symlink resolves to its target", func(t *testing.T) {
		link := filepath.Join(dir, "link")
		require.NoError(t, os.Symlink(target, link))
		got, err := resolveSymlink(link)
		require.NoError(t, err)
		want, _ := filepath.EvalSymlinks(target)
		require.Equal(t, want, got)
	})

	t.Run("symlink loop is an error", func(t *testing.T) {
		a, b := filepath.Join(dir, "loop-a"), filepath.Join(dir, "loop-b")
		require.NoError(t, os.Symlink(b, a))
		require.NoError(t, os.Symlink(a, b))
		_, err := resolveSymlink(a)
		require.Error(t, err)
	})
}

func TestLocateCacheFileUnderHome(t *testing.T) {
	home := useHome(t)
	resolvedHome, err := filepath.EvalSymlinks(home)
	require.NoError(t, err)

	got, err := locateCacheFile("")
	require.NoError(t, err)
	require.Equal(t, filepath.Join(home, ".aws", "saml2aws", "cache"), got)

	got, err = locateCacheFile("prod")
	require.NoError(t, err)
	require.Equal(t, filepath.Join(home, ".aws", "saml2aws", "cache_prod"), got)

	t.Run("symlinked cache file is followed", func(t *testing.T) {
		dir := filepath.Join(home, ".aws", "saml2aws")
		require.NoError(t, os.MkdirAll(dir, 0o700))
		real := filepath.Join(resolvedHome, "elsewhere")
		require.NoError(t, os.WriteFile(real, []byte("x"), 0o600))
		require.NoError(t, os.Symlink(real, filepath.Join(dir, "cache_linked")))
		got, err := locateCacheFile("linked")
		require.NoError(t, err)
		require.Equal(t, real, got)
	})

	t.Run("symlink loop surfaces a wrapped error", func(t *testing.T) {
		dir := filepath.Join(home, ".aws", "saml2aws")
		a, b := filepath.Join(dir, "cache_loop"), filepath.Join(dir, "loop-target")
		require.NoError(t, os.Symlink(b, a))
		require.NoError(t, os.Symlink(a, b))
		_, err := locateCacheFile("loop")
		require.ErrorContains(t, err, "unable to resolve symlink")
	})
}

func TestWriteRawCreatesPrivateDirAndFile(t *testing.T) {
	home := useHome(t)
	p := SAMLCacheProvider{Account: "acct"}
	require.NoError(t, p.WriteRaw("assertion-data"))

	file := filepath.Join(home, ".aws", "saml2aws", "cache_acct")
	fi, err := os.Stat(file)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(SAMLCacheFilePermissions), fi.Mode().Perm())
	di, err := os.Stat(filepath.Dir(file))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(SAMLCacheDirPermissions), di.Mode().Perm())

	got, err := p.ReadRaw()
	require.NoError(t, err)
	require.Equal(t, "assertion-data", got)

	// a second write replaces the content
	require.NoError(t, p.WriteRaw("newer"))
	got, err = p.ReadRaw()
	require.NoError(t, err)
	require.Equal(t, "newer", got)
}

func TestWriteRawErrors(t *testing.T) {
	dir := t.TempDir()

	t.Run("parent path component is a file", func(t *testing.T) {
		blocker := filepath.Join(dir, "blocker")
		require.NoError(t, os.WriteFile(blocker, nil, 0o600))
		p := SAMLCacheProvider{Filename: filepath.Join(blocker, "sub", "cache")}
		require.ErrorContains(t, p.WriteRaw("x"), "Could not write the cache file directory")
	})

	t.Run("target is a directory", func(t *testing.T) {
		target := filepath.Join(dir, "is-a-dir")
		require.NoError(t, os.Mkdir(target, 0o700))
		p := SAMLCacheProvider{Filename: target}
		require.ErrorContains(t, p.WriteRaw("x"), "Could not write the cache file path")
	})

	t.Run("a tilde filename is expanded to the home directory", func(t *testing.T) {
		home := useHome(t)
		p := SAMLCacheProvider{Filename: "~/custom/cache"}
		require.NoError(t, p.WriteRaw("x"))
		_, err := os.Stat(filepath.Join(home, "custom", "cache"))
		require.NoError(t, err)
	})
}

func TestReadRawErrors(t *testing.T) {
	dir := t.TempDir()

	t.Run("missing file", func(t *testing.T) {
		p := SAMLCacheProvider{Filename: filepath.Join(dir, "missing")}
		_, err := p.ReadRaw()
		require.ErrorContains(t, err, "Could not read the cache file path")
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("default location missing", func(t *testing.T) {
		useHome(t)
		_, err := (&SAMLCacheProvider{Account: "nobody"}).ReadRaw()
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("default location resolution error is wrapped", func(t *testing.T) {
		home := useHome(t)
		d := filepath.Join(home, ".aws", "saml2aws")
		require.NoError(t, os.MkdirAll(d, 0o700))
		a, b := filepath.Join(d, "cache_loop"), filepath.Join(d, "other")
		require.NoError(t, os.Symlink(b, a))
		require.NoError(t, os.Symlink(a, b))
		_, err := (&SAMLCacheProvider{Account: "loop"}).ReadRaw()
		require.ErrorContains(t, err, "Could not retrieve cache file path")
		err = (&SAMLCacheProvider{Account: "loop"}).WriteRaw("x")
		require.ErrorContains(t, err, "Could not retrieve cache file path")
	})
}

func TestIsValidRejectsUnusableCaches(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
		return p
	}

	t.Run("missing file", func(t *testing.T) {
		require.False(t, (&SAMLCacheProvider{Filename: filepath.Join(dir, "missing")}).IsValid())
	})
	t.Run("not base64", func(t *testing.T) {
		require.False(t, (&SAMLCacheProvider{Filename: write("b64", "!!! not base64 !!!")}).IsValid())
	})
	t.Run("base64 but not a SAML response", func(t *testing.T) {
		enc := b64.StdEncoding.EncodeToString([]byte("<html>nope</html>"))
		require.False(t, (&SAMLCacheProvider{Filename: write("html", enc)}).IsValid())
	})
	t.Run("empty file", func(t *testing.T) {
		require.False(t, (&SAMLCacheProvider{Filename: write("empty", "")}).IsValid())
	})
	t.Run("default location unreadable for account", func(t *testing.T) {
		useHome(t)
		require.False(t, (&SAMLCacheProvider{Account: "none"}).IsValid())
	})
}

func TestIsValidUsesDefaultLocationAndTildePaths(t *testing.T) {
	home := useHome(t)
	src := assertionFile(t, t.TempDir(), time.Now(), time.Now().Add(10*time.Minute))
	raw, err := os.ReadFile(src)
	require.NoError(t, err)

	byAccount := SAMLCacheProvider{Account: "prod"}
	require.False(t, byAccount.IsValid(), "no cache written yet")
	require.NoError(t, byAccount.WriteRaw(string(raw)))
	require.True(t, byAccount.IsValid())

	byTilde := SAMLCacheProvider{Filename: "~/.aws/saml2aws/cache_prod"}
	require.True(t, byTilde.IsValid())
	require.FileExists(t, filepath.Join(home, ".aws", "saml2aws", "cache_prod"))
}

func TestIsValidHonoursJitterAtExpiry(t *testing.T) {
	// An assertion that expires inside the one second jitter is already invalid,
	// so a token cannot lapse between the check and its use.
	issued := time.Now().Add(-time.Minute)
	src := assertionFile(t, t.TempDir(), issued, time.Now().Add(500*time.Millisecond).Truncate(time.Second))
	require.False(t, (&SAMLCacheProvider{Filename: src}).IsValid())
}
