//go:build !windows

package commands

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/pkg/cfg"
	"github.com/versent/saml2aws/v2/pkg/flags"
)

func loadSaved(t *testing.T, file, name string) *cfg.IDPAccount {
	t.Helper()
	cm, err := cfg.NewConfigManager(file)
	require.NoError(t, err)
	a, err := cm.LoadIDPAccount(name)
	require.NoError(t, err)
	return a
}

func TestConfigureSkipPromptSavesFlagValues(t *testing.T) {
	e := newEnv(t)
	h := &memHelper{}
	useCredentialsHelper(t, h)

	err := Configure(&flags.CommonFlags{
		ConfigFile:  e.config,
		IdpAccount:  "work",
		URL:         "https://idp.example.com",
		Username:    "alice",
		IdpProvider: "KeyCloak",
		MFA:         "Auto",
		Profile:     "work-profile",
		Region:      "ap-southeast-2",
		SkipPrompt:  true,
	})
	require.NoError(t, err)

	got := loadSaved(t, e.config, "work")
	assert.Equal(t, "https://idp.example.com", got.URL)
	assert.Equal(t, "alice", got.Username)
	assert.Equal(t, "KeyCloak", got.Provider)
	assert.Equal(t, "work-profile", got.Profile)
	assert.Equal(t, "ap-southeast-2", got.Region)
	assert.Empty(t, h.store, "storage is unsupported so nothing is stored")
}

func TestConfigureDoesNotDisturbOtherAccounts(t *testing.T) {
	e := newEnv(t)
	e.writeAccount(t, "https://existing.example.com")

	require.NoError(t, Configure(&flags.CommonFlags{
		ConfigFile: e.config, IdpAccount: "second", URL: "https://second.example.com",
		IdpProvider: "KeyCloak", MFA: "Auto", SkipPrompt: true,
	}))

	assert.Equal(t, "https://existing.example.com", loadSaved(t, e.config, "test").URL)
	assert.Equal(t, "https://second.example.com", loadSaved(t, e.config, "second").URL)
}

func TestConfigureValidationFailureWritesNothing(t *testing.T) {
	e := newEnv(t)
	err := Configure(&flags.CommonFlags{ConfigFile: e.config, IdpAccount: "bad", SkipPrompt: true})
	assert.ErrorContains(t, err, "failed to save configuration")
	_, statErr := os.Stat(e.config)
	assert.True(t, os.IsNotExist(statErr))
}

func TestConfigureStoresPasswordWhenKeychainSupported(t *testing.T) {
	e := newEnv(t)
	h := &memHelper{supports: true}
	useCredentialsHelper(t, h)

	require.NoError(t, Configure(&flags.CommonFlags{
		ConfigFile: e.config, IdpAccount: "work", URL: "https://idp.example.com", Username: "alice",
		Password: "s3cret", IdpProvider: "KeyCloak", MFA: "Auto", SkipPrompt: true,
	}))
	assert.Equal(t, [2]string{"alice", "s3cret"}, h.store["https://idp.example.com"])
}

func TestConfigureKeychainFailureStopsBeforeSavingConfig(t *testing.T) {
	e := newEnv(t)
	useCredentialsHelper(t, &memHelper{supports: true, addErr: assert.AnError})

	err := Configure(&flags.CommonFlags{
		ConfigFile: e.config, IdpAccount: "work", URL: "https://idp.example.com", Username: "alice",
		Password: "s3cret", IdpProvider: "KeyCloak", MFA: "Auto", SkipPrompt: true,
	})
	assert.ErrorContains(t, err, "error storing password in keychain")
	_, statErr := os.Stat(e.config)
	assert.True(t, os.IsNotExist(statErr), "config must not be written when the keychain write failed")
}

func TestConfigureDisableKeychainSkipsStorage(t *testing.T) {
	e := newEnv(t)
	h := &memHelper{supports: true}
	useCredentialsHelper(t, h)

	require.NoError(t, Configure(&flags.CommonFlags{
		ConfigFile: e.config, IdpAccount: "work", URL: "https://idp.example.com", Username: "alice",
		Password: "s3cret", IdpProvider: "KeyCloak", MFA: "Auto", SkipPrompt: true, DisableKeychain: true,
	}))
	assert.Empty(t, h.store)
	assert.Equal(t, "https://idp.example.com", loadSaved(t, e.config, "work").URL)
}

func TestConfigureInteractive(t *testing.T) {
	t.Run("prompted answers are saved and the password is stored", func(t *testing.T) {
		e := newEnv(t)
		h := &memHelper{supports: true}
		useCredentialsHelper(t, h)
		sp := usePrompter(t, map[string]string{
			"Please choose a provider:": "KeyCloak",
			"Please choose an MFA":      "Auto",
			"AWS Profile":               "interactive",
			"URL":                       "https://typed.example.com",
			"Username":                  "typed-user",
			"Enter password":            "typed-pw",
		})

		require.NoError(t, Configure(&flags.CommonFlags{ConfigFile: e.config, IdpAccount: "work"}))

		got := loadSaved(t, e.config, "work")
		assert.Equal(t, "KeyCloak", got.Provider)
		assert.Equal(t, "interactive", got.Profile)
		assert.Equal(t, "https://typed.example.com", got.URL)
		assert.Equal(t, "typed-user", got.Username)
		assert.Equal(t, [2]string{"typed-user", "typed-pw"}, h.store["https://typed.example.com"])
		assert.Contains(t, sp.asked, "Enter password")
	})

	t.Run("a password flag is not prompted for", func(t *testing.T) {
		e := newEnv(t)
		h := &memHelper{supports: true}
		useCredentialsHelper(t, h)
		sp := usePrompter(t, map[string]string{
			"Please choose a provider:": "KeyCloak", "Please choose an MFA": "Auto",
			"URL": "https://idp.example.com", "Username": "alice",
		})
		require.NoError(t, Configure(&flags.CommonFlags{ConfigFile: e.config, IdpAccount: "work", Password: "flag-pw"}))
		assert.NotContains(t, sp.asked, "Enter password")
		assert.Equal(t, "flag-pw", h.store["https://idp.example.com"][1])
	})

	t.Run("an empty password still saves the configuration", func(t *testing.T) {
		e := newEnv(t)
		h := &memHelper{supports: true}
		useCredentialsHelper(t, h)
		usePrompter(t, map[string]string{
			"Please choose a provider:": "KeyCloak", "Please choose an MFA": "Auto",
			"URL": "https://idp.example.com", "Username": "alice", "Enter password": "",
		})
		require.NoError(t, Configure(&flags.CommonFlags{ConfigFile: e.config, IdpAccount: "work"}))
		assert.Empty(t, h.store)
		assert.Equal(t, "https://idp.example.com", loadSaved(t, e.config, "work").URL)
	})

	t.Run("no password prompt when the keychain is unsupported", func(t *testing.T) {
		e := newEnv(t)
		sp := usePrompter(t, map[string]string{
			"Please choose a provider:": "KeyCloak", "Please choose an MFA": "Auto",
			"URL": "https://idp.example.com", "Username": "alice",
		})
		require.NoError(t, Configure(&flags.CommonFlags{ConfigFile: e.config, IdpAccount: "work"}))
		assert.NotContains(t, sp.asked, "Enter password")
	})

	t.Run("existing values are offered as defaults", func(t *testing.T) {
		e := newEnv(t)
		require.NoError(t, os.WriteFile(e.config, []byte("[test]\nurl = https://existing.example.com\nusername = alice\nprovider = KeyCloak\nmfa = Auto\naws_profile = existing\n"), 0o600))
		usePrompter(t, nil) // accept every default
		require.NoError(t, Configure(&flags.CommonFlags{ConfigFile: e.config, IdpAccount: "test"}))
		got := loadSaved(t, e.config, "test")
		assert.Equal(t, "https://existing.example.com", got.URL)
		assert.Equal(t, "alice", got.Username)
		assert.Equal(t, "KeyCloak", got.Provider)
		assert.Equal(t, "existing", got.Profile)
	})
}

func TestConfigureUnreadableConfigFile(t *testing.T) {
	e := newEnv(t)
	blocker := filepath.Join(e.home, "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	err := Configure(&flags.CommonFlags{
		ConfigFile: filepath.Join(blocker, "cfg"), IdpAccount: "w", URL: "https://idp", IdpProvider: "KeyCloak", MFA: "Auto", SkipPrompt: true,
	})
	assert.ErrorContains(t, err, "failed to load idp account")
}
