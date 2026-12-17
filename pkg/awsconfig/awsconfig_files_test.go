//go:build !windows

package awsconfig

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	homedir "github.com/mitchellh/go-homedir"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func useHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	prev := homedir.DisableCache
	homedir.DisableCache = true
	t.Cleanup(func() { homedir.DisableCache = prev })
	return home
}

func sampleCreds() *AWSCredentials {
	return &AWSCredentials{
		AWSAccessKey:     "AKIA-TEST",
		AWSSecretKey:     "secret",
		AWSSessionToken:  "session",
		AWSSecurityToken: "security",
		PrincipalARN:     "arn:aws:iam::123456789012:saml-provider/idp",
		Expires:          time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC),
		Region:           "ap-southeast-2",
	}
}

func TestNewSharedCredentials(t *testing.T) {
	p := NewSharedCredentials("prof", "/some/file")
	assert.Equal(t, "prof", p.Profile)
	assert.Equal(t, "/some/file", p.Filename)
}

func TestLocateConfigFile(t *testing.T) {
	t.Run("AWS_SHARED_CREDENTIALS_FILE wins", func(t *testing.T) {
		t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/custom/creds")
		got, err := locateConfigFile()
		require.NoError(t, err)
		assert.Equal(t, "/custom/creds", got)
	})

	t.Run("defaults to ~/.aws/credentials", func(t *testing.T) {
		t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "")
		home := useHome(t)
		got, err := locateConfigFile()
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(home, ".aws", "credentials"), got)
	})

	t.Run("a symlinked default is resolved", func(t *testing.T) {
		t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "")
		home := useHome(t)
		real := filepath.Join(t.TempDir(), "real")
		require.NoError(t, os.WriteFile(real, nil, 0o600))
		resolvedReal, err := filepath.EvalSymlinks(real)
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll(filepath.Join(home, ".aws"), 0o700))
		require.NoError(t, os.Symlink(real, filepath.Join(home, ".aws", "credentials")))
		got, err := locateConfigFile()
		require.NoError(t, err)
		assert.Equal(t, resolvedReal, got)
	})

	t.Run("a symlink loop is reported", func(t *testing.T) {
		t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "")
		home := useHome(t)
		d := filepath.Join(home, ".aws")
		require.NoError(t, os.MkdirAll(d, 0o700))
		require.NoError(t, os.Symlink(filepath.Join(d, "b"), filepath.Join(d, "credentials")))
		require.NoError(t, os.Symlink(filepath.Join(d, "credentials"), filepath.Join(d, "b")))
		_, err := locateConfigFile()
		assert.ErrorContains(t, err, "unable to resolve symlink")
	})
}

func TestResolveFilenameCachesLocatedPath(t *testing.T) {
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/first")
	p := &CredentialsProvider{Profile: "saml"}
	got, err := p.resolveFilename()
	require.NoError(t, err)
	assert.Equal(t, "/first", got)

	// once resolved, later environment changes do not move the file
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/second")
	got, err = p.resolveFilename()
	require.NoError(t, err)
	assert.Equal(t, "/first", got)
}

func TestSaveLoadRoundTripAllFields(t *testing.T) {
	file := filepath.Join(t.TempDir(), "credentials")
	p := &CredentialsProvider{Filename: file, Profile: "saml"}
	want := sampleCreds()
	require.NoError(t, p.Save(want))

	got, err := p.Load()
	require.NoError(t, err)
	assert.Equal(t, want.AWSAccessKey, got.AWSAccessKey)
	assert.Equal(t, want.AWSSecretKey, got.AWSSecretKey)
	assert.Equal(t, want.AWSSessionToken, got.AWSSessionToken)
	assert.Equal(t, want.AWSSecurityToken, got.AWSSecurityToken)
	assert.Equal(t, want.PrincipalARN, got.PrincipalARN)
	assert.Equal(t, want.Region, got.Region)
	assert.True(t, want.Expires.Equal(got.Expires), "expiry %v != %v", want.Expires, got.Expires)
}

func TestSaveOmitsEmptyRegion(t *testing.T) {
	file := filepath.Join(t.TempDir(), "credentials")
	p := &CredentialsProvider{Filename: file, Profile: "saml"}
	c := sampleCreds()
	c.Region = ""
	require.NoError(t, p.Save(c))
	raw, err := os.ReadFile(file)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "region")
}

func TestSaveKeepsOtherProfilesAndFilePermissions(t *testing.T) {
	file := filepath.Join(t.TempDir(), "credentials")
	original := "[default]\naws_access_key_id = keep-me\naws_secret_access_key = keep-secret\n"
	require.NoError(t, os.WriteFile(file, []byte(original), 0o640))
	require.NoError(t, os.Chmod(file, 0o640)) // WriteFile is subject to the umask

	p := &CredentialsProvider{Filename: file, Profile: "saml"}
	require.NoError(t, p.Save(sampleCreds()))

	raw, err := os.ReadFile(file)
	require.NoError(t, err)
	assert.Contains(t, string(raw), "keep-me")
	assert.Contains(t, string(raw), "[saml]")

	fi, err := os.Stat(file)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), fi.Mode().Perm(), "existing permissions are preserved")

	// no temp files are left behind
	entries, err := os.ReadDir(filepath.Dir(file))
	require.NoError(t, err)
	for _, e := range entries {
		assert.NotContains(t, e.Name(), ".credentials.tmp.")
	}
}

func TestSaveCreatesNewFileWithPrivatePermissions(t *testing.T) {
	file := filepath.Join(t.TempDir(), "sub", "credentials")
	p := &CredentialsProvider{Filename: file, Profile: "saml"}
	require.NoError(t, p.Save(sampleCreds()))
	fi, err := os.Stat(file)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	di, err := os.Stat(filepath.Dir(file))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), di.Mode().Perm())
}

func TestSaveReplacesExistingProfile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "credentials")
	p := &CredentialsProvider{Filename: file, Profile: "saml"}
	first := sampleCreds()
	require.NoError(t, p.Save(first))

	second := sampleCreds()
	second.AWSAccessKey = "AKIA-NEW"
	require.NoError(t, p.Save(second))

	got, err := p.Load()
	require.NoError(t, err)
	assert.Equal(t, "AKIA-NEW", got.AWSAccessKey)
}

func TestSaveErrors(t *testing.T) {
	t.Run("cannot create the credentials directory", func(t *testing.T) {
		blocker := filepath.Join(t.TempDir(), "blocker")
		require.NoError(t, os.WriteFile(blocker, nil, 0o600))
		p := &CredentialsProvider{Filename: filepath.Join(blocker, "sub", "credentials"), Profile: "saml"}
		assert.ErrorContains(t, p.Save(sampleCreds()), "unable to create")
	})

	t.Run("read only directory cannot hold the lock file", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permissions")
		}
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		p := &CredentialsProvider{Filename: filepath.Join(dir, "credentials"), Profile: "saml"}
		assert.ErrorContains(t, p.Save(sampleCreds()), "unable to create credentials file lock")
	})

	t.Run("filename is a directory", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "credentials")
		require.NoError(t, os.Mkdir(target, 0o700))
		p := &CredentialsProvider{Filename: target, Profile: "saml"}
		assert.Error(t, p.Save(sampleCreds()))
	})

	t.Run("failed save does not clobber the existing file", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permissions")
		}
		dir := t.TempDir()
		file := filepath.Join(dir, "credentials")
		require.NoError(t, os.WriteFile(file, []byte("[default]\nk = v\n"), 0o600))
		// lock file already exists so the lock succeeds, but no temp file can be created
		require.NoError(t, os.WriteFile(lockFilePath(file), nil, 0o600))
		require.NoError(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

		p := &CredentialsProvider{Filename: file, Profile: "saml"}
		assert.ErrorContains(t, p.Save(sampleCreds()), "unable to create temp file")

		require.NoError(t, os.Chmod(dir, 0o700))
		raw, err := os.ReadFile(file)
		require.NoError(t, err)
		assert.Equal(t, "[default]\nk = v\n", string(raw))
	})
}

func TestLoadErrors(t *testing.T) {
	dir := t.TempDir()

	t.Run("missing file", func(t *testing.T) {
		p := &CredentialsProvider{Filename: filepath.Join(dir, "missing"), Profile: "saml"}
		_, err := p.Load()
		assert.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("missing profile", func(t *testing.T) {
		file := filepath.Join(dir, "other")
		require.NoError(t, os.WriteFile(file, []byte("[default]\naws_access_key_id = x\n"), 0o600))
		p := &CredentialsProvider{Filename: file, Profile: "saml"}
		_, err := p.Load()
		assert.ErrorIs(t, err, ErrCredentialsNotFound)
	})

	t.Run("unresolvable default location", func(t *testing.T) {
		t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "")
		home := useHome(t)
		d := filepath.Join(home, ".aws")
		require.NoError(t, os.MkdirAll(d, 0o700))
		require.NoError(t, os.Symlink(filepath.Join(d, "b"), filepath.Join(d, "credentials")))
		require.NoError(t, os.Symlink(filepath.Join(d, "credentials"), filepath.Join(d, "b")))
		p := &CredentialsProvider{Profile: "saml"}
		_, err := p.Load()
		assert.Error(t, err)
		assert.False(t, func() bool { ok, _ := p.CredsExists(); return ok }())
		assert.True(t, p.Expired())
	})
}

func TestExpired(t *testing.T) {
	file := filepath.Join(t.TempDir(), "credentials")
	p := &CredentialsProvider{Filename: file, Profile: "saml"}

	assert.True(t, p.Expired(), "no file counts as expired")

	c := sampleCreds()
	c.Expires = time.Now().Add(time.Hour)
	require.NoError(t, p.Save(c))
	assert.False(t, p.Expired())

	c.Expires = time.Now().Add(-time.Minute)
	require.NoError(t, p.Save(c))
	assert.True(t, p.Expired())
}

func TestCredsExists(t *testing.T) {
	t.Run("an absent file is created with an empty profile", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "nested", "credentials")
		p := &CredentialsProvider{Filename: file, Profile: "saml"}
		ok, err := p.CredsExists()
		require.NoError(t, err)
		assert.True(t, ok)
		raw, err := os.ReadFile(file)
		require.NoError(t, err)
		assert.Equal(t, "[saml]", string(raw))
	})

	t.Run("an existing file is left alone", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "credentials")
		require.NoError(t, os.WriteFile(file, []byte("[x]\n"), 0o600))
		p := &CredentialsProvider{Filename: file, Profile: "saml"}
		ok, err := p.CredsExists()
		require.NoError(t, err)
		assert.True(t, ok)
		raw, _ := os.ReadFile(file)
		assert.Equal(t, "[x]\n", string(raw))
	})

	t.Run("uncreatable location is an error", func(t *testing.T) {
		blocker := filepath.Join(t.TempDir(), "blocker")
		require.NoError(t, os.WriteFile(blocker, nil, 0o600))
		p := &CredentialsProvider{Filename: filepath.Join(blocker, "credentials"), Profile: "saml"}
		ok, err := p.CredsExists()
		assert.False(t, ok)
		assert.Error(t, err)
	})
}

func TestResolveSymlink(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	got, err := resolveSymlink(missing)
	require.NoError(t, err)
	assert.Equal(t, missing, got)

	real := filepath.Join(dir, "real")
	require.NoError(t, os.WriteFile(real, nil, 0o600))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(real, link))
	want, _ := filepath.EvalSymlinks(real)
	got, err = resolveSymlink(link)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

func TestLockFilePath(t *testing.T) {
	assert.Equal(t, "/a/b/credentials.lck", lockFilePath("/a/b/credentials"))
}

func TestFileLockCreatesLockBesideFileAndIsReusable(t *testing.T) {
	file := filepath.Join(t.TempDir(), "credentials")
	for i := 0; i < 2; i++ {
		l, err := newFileLock(file)
		require.NoError(t, err)
		require.NoError(t, l.Lock())
		require.NoError(t, l.Unlock())
	}
	assert.FileExists(t, lockFilePath(file))

	_, err := newFileLock(filepath.Join(t.TempDir(), "no-dir", "credentials"))
	assert.Error(t, err)
}
