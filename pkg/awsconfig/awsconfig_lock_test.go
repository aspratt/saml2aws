package awsconfig

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// First-ever login: the credentials directory does not exist yet.
func TestSaveCreatesMissingDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "newdir")
	filename := filepath.Join(dir, "credentials")

	p := &CredentialsProvider{Filename: filename, Profile: "saml"}
	err := p.Save(&AWSCredentials{AWSAccessKey: "k", AWSSecretKey: "s", AWSSessionToken: "t", AWSSecurityToken: "t"})
	require.NoError(t, err)

	got, err := p.Load()
	require.NoError(t, err)
	assert.Equal(t, "k", got.AWSAccessKey)
}

// A symlinked credentials file (dotfile managers) must stay a symlink.
func TestSavePreservesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real-credentials")
	require.NoError(t, os.WriteFile(target, []byte("[default]\n"), 0600))
	link := filepath.Join(dir, "credentials")
	require.NoError(t, os.Symlink(target, link))

	p := &CredentialsProvider{Filename: link, Profile: "saml"}
	require.NoError(t, p.Save(&AWSCredentials{AWSAccessKey: "k", AWSSecretKey: "s", AWSSessionToken: "t", AWSSecurityToken: "t"}))

	fi, err := os.Lstat(link)
	require.NoError(t, err)
	assert.True(t, fi.Mode()&os.ModeSymlink != 0, "credentials symlink was replaced by a regular file")

	data, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Contains(t, string(data), "[saml]")
}
