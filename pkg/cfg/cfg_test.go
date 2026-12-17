package cfg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mitchellh/go-homedir"
	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/pkg/prompter"
)

const throwAwayConfig = "example/saml2aws.test.ini"

func TestNewConfigManagerNew(t *testing.T) {

	cfgm, err := NewConfigManager("example/saml2aws.ini")
	require.Nil(t, err)
	require.NotNil(t, cfgm)
}

func TestIDPAccountString(t *testing.T) {
	cfgm, err := NewConfigManager("example/saml2aws.ini")
	require.Nil(t, err)

	require.NotNil(t, cfgm)

	idpAccount, err := cfgm.LoadIDPAccount("test123")
	require.Nil(t, err)
	s := idpAccount.String()
	require.Contains(t, s, "urn:amazon:webservices\n")
}

func TestNewConfigManagerDefaultEmpty(t *testing.T) {
	cfgm, err := NewConfigManager("")
	require.Nil(t, err)
	require.Contains(t, cfgm.configPath, ".saml2aws")
	idpAccount, err := cfgm.LoadIDPAccount("foo")
	require.Nil(t, err)
	require.Equal(t, idpAccount.URL, "")
}

func TestNewConfigManagerLoad(t *testing.T) {

	cfgm, err := NewConfigManager("example/saml2aws.ini")
	require.Nil(t, err)

	require.NotNil(t, cfgm)

	idpAccount, err := cfgm.LoadIDPAccount("test123")
	require.Nil(t, err)
	require.Equal(t, &IDPAccount{
		Name:                 "test123",
		URL:                  "https://id.whatever.com/#/hash",
		Username:             "abc@whatever.com",
		Provider:             "keycloak",
		MFA:                  "sms",
		AmazonWebservicesURN: DefaultAmazonWebservicesURN,
		SessionDuration:      3600,
		Profile:              "saml",
	}, idpAccount)

	idpAccount, err = cfgm.LoadIDPAccount("")
	require.Nil(t, err)
	require.Equal(t, &IDPAccount{
		AmazonWebservicesURN: DefaultAmazonWebservicesURN,
		SessionDuration:      3600,
		Profile:              "saml",
	}, idpAccount)
}

func TestNewConfigManagerSave(t *testing.T) {

	cfgm, err := NewConfigManager(throwAwayConfig)
	require.Nil(t, err)

	err = cfgm.SaveIDPAccount("testing2", &IDPAccount{
		URL:      "https://id.whatever.com",
		MFA:      "none",
		Provider: "keycloak",
		Username: "abc@whatever.com",
		Profile:  "saml",
	})
	require.Nil(t, err)
	idpAccount, err := cfgm.LoadIDPAccount("testing2")
	require.Nil(t, err)
	require.Equal(t, &IDPAccount{
		Name:                 "testing2",
		URL:                  "https://id.whatever.com",
		Username:             "abc@whatever.com",
		Provider:             "keycloak",
		MFA:                  "none",
		AmazonWebservicesURN: DefaultAmazonWebservicesURN,
		Profile:              "saml",
	}, idpAccount)

	os.Remove(throwAwayConfig)

}

func TestNewIDPAccountDefaults(t *testing.T) {
	a := NewIDPAccount()
	require.Equal(t, DefaultAmazonWebservicesURN, a.AmazonWebservicesURN)
	require.Equal(t, DefaultSessionDuration, a.SessionDuration)
	require.Equal(t, DefaultProfile, a.Profile)
	require.Empty(t, a.URL)
}

func TestIDPAccountStringProviderSections(t *testing.T) {
	base := IDPAccount{URL: "https://idp", Username: "u", MFA: "Auto", Profile: "p", Region: "ap-southeast-2"}

	t.Run("generic provider has no provider-specific lines", func(t *testing.T) {
		a := base
		a.Provider = "KeyCloak"
		s := a.String()
		require.Contains(t, s, "URL: https://idp")
		require.Contains(t, s, "Region: ap-southeast-2")
		require.NotContains(t, s, "AppID")
		require.NotContains(t, s, "ResourceID")
		require.NotContains(t, s, "DisableSessions")
	})
	t.Run("onelogin shows app id and subdomain", func(t *testing.T) {
		a := base
		a.Provider, a.AppID, a.Subdomain = "OneLogin", "app-1", "sub"
		s := a.String()
		require.Contains(t, s, "AppID: app-1")
		require.Contains(t, s, "Subdomain: sub")
	})
	t.Run("azuread shows app id", func(t *testing.T) {
		a := base
		a.Provider, a.AppID = "AzureAD", "app-2"
		require.Contains(t, a.String(), "AppID: app-2")
	})
	t.Run("f5apm shows resource id", func(t *testing.T) {
		a := base
		a.Provider, a.ResourceID = "F5APM", "res-1"
		require.Contains(t, a.String(), "ResourceID: res-1")
	})
	t.Run("okta shows session settings", func(t *testing.T) {
		a := base
		a.Provider, a.DisableSessions, a.DisableRememberDevice = "Okta", true, false
		s := a.String()
		require.Contains(t, s, "DisableSessions: true")
		require.Contains(t, s, "DisableRememberDevice: false")

		a.DisableSessions, a.DisableRememberDevice = false, true
		s = a.String()
		require.Contains(t, s, "DisableSessions: false")
		require.Contains(t, s, "DisableRememberDevice: true")
	})
}

func TestIDPAccountValidate(t *testing.T) {
	valid := func() IDPAccount {
		return IDPAccount{URL: "https://idp", Provider: "KeyCloak", MFA: "Auto", Profile: "saml"}
	}

	cases := []struct {
		name    string
		mutate  func(*IDPAccount)
		wantErr string
	}{
		{"valid", func(*IDPAccount) {}, ""},
		{"onelogin without app id", func(a *IDPAccount) { a.Provider = "OneLogin"; a.Subdomain = "s" }, "app ID empty"},
		{"onelogin without subdomain", func(a *IDPAccount) { a.Provider = "OneLogin"; a.AppID = "x" }, "subdomain empty"},
		{"onelogin complete", func(a *IDPAccount) { a.Provider = "OneLogin"; a.AppID = "x"; a.Subdomain = "s" }, ""},
		{"f5apm without resource id", func(a *IDPAccount) { a.Provider = "F5APM" }, "Resource ID empty"},
		{"azuread without app id", func(a *IDPAccount) { a.Provider = "AzureAD" }, "app ID empty"},
		{"empty url", func(a *IDPAccount) { a.URL = "" }, "URL empty"},
		{"unparseable url", func(a *IDPAccount) { a.URL = "http://[::1" }, "URL parse failed"},
		{"empty provider", func(a *IDPAccount) { a.Provider = "" }, "Provider empty"},
		{"empty mfa", func(a *IDPAccount) { a.MFA = "" }, "MFA empty"},
		{"browser provider needs no mfa", func(a *IDPAccount) { a.Provider = "Browser"; a.MFA = "" }, ""},
		{"empty profile", func(a *IDPAccount) { a.Profile = "" }, "Profile empty"},
		{"invalid prompter", func(a *IDPAccount) { a.Prompter = "nope" }, "Prompter nope is not valid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prev := prompter.ActivePrompter
			t.Cleanup(func() { prompter.SetPrompter(prev) })

			a := valid()
			tc.mutate(&a)
			err := a.Validate()
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestNewConfigManagerExpandsHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	// go-homedir caches the first lookup; disable that so HOME is honoured.
	prevCache := homedir.DisableCache
	homedir.DisableCache = true
	t.Cleanup(func() { homedir.DisableCache = prevCache })
	cm, err := NewConfigManager("~/custom.ini")
	require.NoError(t, err)
	require.Equal(t, filepath.Join(home, "custom.ini"), cm.configPath)
}

func TestConfigManagerRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "saml2aws")
	cm, err := NewConfigManager(path)
	require.NoError(t, err)

	full := &IDPAccount{
		URL: "https://idp.example.com", Username: "alice", Provider: "Okta", MFA: "PUSH",
		SkipVerify: true, Timeout: 30, AmazonWebservicesURN: "urn:amazon:webservices:us-gov",
		SessionDuration: 7200, Profile: "work", RoleARN: "arn:aws:iam::1:role/r", Region: "us-east-1",
		SAMLCache: true, SAMLCacheFile: "/tmp/cache.xml", DisableSessions: true,
		UserAgent: "ua", UserAgentOverride: "ua-override", Headless: true,
	}
	require.NoError(t, cm.SaveIDPAccount("work", full))
	require.NoError(t, cm.SaveIDPAccount("other", &IDPAccount{URL: "https://o", Provider: "KeyCloak", MFA: "Auto", Profile: "o"}))

	got, err := cm.LoadIDPAccount("work")
	require.NoError(t, err)
	want := *full
	want.Name = "work"
	require.Equal(t, &want, got)

	// the second account is kept alongside the first
	other, err := cm.LoadIDPAccount("other")
	require.NoError(t, err)
	require.Equal(t, "https://o", other.URL)

	// omitempty fields are not written when unset
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "browser_type")
	require.NotContains(t, string(raw), "kc_auth_error_message")
	require.Contains(t, string(raw), "[work]")
}

func TestSaveIDPAccountErrors(t *testing.T) {
	dir := t.TempDir()

	t.Run("validation failure is wrapped and nothing is written", func(t *testing.T) {
		path := filepath.Join(dir, "invalid")
		cm, err := NewConfigManager(path)
		require.NoError(t, err)
		err = cm.SaveIDPAccount("x", &IDPAccount{})
		require.ErrorContains(t, err, "Account validation failed")
		_, statErr := os.Stat(path)
		require.True(t, os.IsNotExist(statErr))
	})

	t.Run("saving an existing name updates it in place", func(t *testing.T) {
		cm, err := NewConfigManager(filepath.Join(dir, "dup"))
		require.NoError(t, err)
		acct := &IDPAccount{URL: "https://first", Provider: "KeyCloak", MFA: "Auto", Profile: "o"}
		require.NoError(t, cm.SaveIDPAccount("same", acct))
		acct.URL = "https://second"
		require.NoError(t, cm.SaveIDPAccount("same", acct))
		got, err := cm.LoadIDPAccount("same")
		require.NoError(t, err)
		require.Equal(t, "https://second", got.URL)
		raw, err := os.ReadFile(cm.configPath)
		require.NoError(t, err)
		require.Equal(t, 1, strings.Count(string(raw), "[same]"))
	})

	t.Run("unwritable location", func(t *testing.T) {
		cm, err := NewConfigManager(filepath.Join(dir, "missing-dir", "file"))
		require.NoError(t, err)
		err = cm.SaveIDPAccount("x", &IDPAccount{URL: "https://o", Provider: "KeyCloak", MFA: "Auto", Profile: "o"})
		require.ErrorContains(t, err, "Failed to save configuration file")
	})
}

func TestLoadIDPAccountErrors(t *testing.T) {
	dir := t.TempDir()

	t.Run("malformed ini", func(t *testing.T) {
		path := filepath.Join(dir, "bad.ini")
		require.NoError(t, os.WriteFile(path, []byte("[unterminated\nkey"), 0o600))
		cm, err := NewConfigManager(path)
		require.NoError(t, err)
		_, err = cm.LoadIDPAccount("x")
		require.ErrorContains(t, err, "Unable to load configuration file")
	})

	t.Run("unparseable number keeps the default", func(t *testing.T) {
		path := filepath.Join(dir, "types.ini")
		require.NoError(t, os.WriteFile(path, []byte("[x]\naws_session_duration = notanumber\n"), 0o600))
		cm, err := NewConfigManager(path)
		require.NoError(t, err)
		a, err := cm.LoadIDPAccount("x")
		require.NoError(t, err)
		require.Equal(t, DefaultSessionDuration, a.SessionDuration)
	})

	t.Run("missing file yields defaults for the named account", func(t *testing.T) {
		cm, err := NewConfigManager(filepath.Join(dir, "does-not-exist"))
		require.NoError(t, err)
		a, err := cm.LoadIDPAccount("fresh")
		require.NoError(t, err)
		require.Equal(t, "fresh", a.Name)
		require.Equal(t, DefaultProfile, a.Profile)
	})

	t.Run("inline comments after a space are stripped", func(t *testing.T) {
		path := filepath.Join(dir, "comment.ini")
		require.NoError(t, os.WriteFile(path, []byte("[x]\nurl = https://idp ; trailing\n"), 0o600))
		cm, err := NewConfigManager(path)
		require.NoError(t, err)
		a, err := cm.LoadIDPAccount("x")
		require.NoError(t, err)
		require.Equal(t, "https://idp", a.URL)
	})
}
