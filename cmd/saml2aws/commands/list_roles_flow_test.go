//go:build !windows

package commands

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/h2non/gock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/pkg/flags"
)

func TestListRolesEndToEndWithShellProvider(t *testing.T) {
	defer gock.Off()
	e := newEnv(t)
	e.writeAccount(t, idpScript(t, assertionB64(t), 0))
	mockAWSSignIn(t)

	out := captureStdout(t, func() {
		err := ListRoles(e.loginFlags(func(lf *flags.LoginExecFlags) { lf.JSON = true }))
		assert.NoError(t, err)
	})

	var accounts []map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &accounts))
	assert.NotEmpty(t, accounts)
}

func TestListRolesErrors(t *testing.T) {
	t.Run("invalid account", func(t *testing.T) {
		e := newEnv(t)
		require.NoError(t, os.WriteFile(e.config, []byte("[test]\nprovider = Shell\n"), 0o600))
		assert.ErrorContains(t, ListRoles(e.loginFlags(nil)), "error building login details")
	})
	t.Run("idp failure", func(t *testing.T) {
		e := newEnv(t)
		e.writeAccount(t, idpScript(t, "", 1))
		assert.ErrorContains(t, ListRoles(e.loginFlags(nil)), "error authenticating to IdP")
	})
	t.Run("assertion is not base64", func(t *testing.T) {
		e := newEnv(t)
		e.writeAccount(t, idpScript(t, "!!!", 0))
		assert.ErrorContains(t, ListRoles(e.loginFlags(nil)), "error decoding saml assertion")
	})
	t.Run("keychain failure", func(t *testing.T) {
		e := newEnv(t)
		e.writeAccount(t, idpScript(t, assertionB64(t), 0))
		useCredentialsHelper(t, &memHelper{addErr: assert.AnError})
		lf := e.loginFlags(func(lf *flags.LoginExecFlags) { lf.CommonFlags.DisableKeychain = false })
		assert.ErrorContains(t, ListRoles(lf), "error storing password in keychain")
	})
}
