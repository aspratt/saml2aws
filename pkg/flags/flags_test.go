package flags

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/versent/saml2aws/v2/pkg/cfg"
)

func TestOverrideAllFlags(t *testing.T) {

	commonFlags := &CommonFlags{
		IdpProvider:          "ADFS",
		MFA:                  "mymfa",
		SkipVerify:           true,
		URL:                  "https://id.example.com",
		Username:             "myuser",
		AmazonWebservicesURN: "urn:amazon:webservices",
		SessionDuration:      3600,
		Profile:              "saml",
	}
	idpa := &cfg.IDPAccount{
		Provider:             "Ping",
		MFA:                  "none",
		SkipVerify:           false,
		URL:                  "https://id.test.com",
		Username:             "test123",
		AmazonWebservicesURN: "urn:amazon:webservices:govcloud",
	}

	expected := &cfg.IDPAccount{
		Provider:             "ADFS",
		MFA:                  "mymfa",
		SkipVerify:           true,
		URL:                  "https://id.example.com",
		Username:             "myuser",
		AmazonWebservicesURN: "urn:amazon:webservices",
		SessionDuration:      3600,
		Profile:              "saml",
	}
	ApplyFlagOverrides(commonFlags, idpa)

	assert.Equal(t, expected, idpa)
}

func TestNoOverrides(t *testing.T) {

	commonFlags := &CommonFlags{
		IdpProvider:          "",
		MFA:                  "",
		SkipVerify:           false,
		URL:                  "",
		Username:             "",
		AmazonWebservicesURN: "",
	}
	idpa := &cfg.IDPAccount{
		Provider:             "Ping",
		MFA:                  "none",
		SkipVerify:           false,
		URL:                  "https://id.test.com",
		Username:             "test123",
		AmazonWebservicesURN: "urn:amazon:webservices:govcloud",
	}

	expected := &cfg.IDPAccount{
		Provider:             "Ping",
		MFA:                  "none",
		SkipVerify:           false,
		URL:                  "https://id.test.com",
		Username:             "test123",
		AmazonWebservicesURN: "urn:amazon:webservices:govcloud",
	}
	ApplyFlagOverrides(commonFlags, idpa)

	assert.Equal(t, expected, idpa)
}

func TestApplyFlagOverridesUserAgent(t *testing.T) {
	account := &cfg.IDPAccount{}
	ApplyFlagOverrides(&CommonFlags{}, account)
	assert.Empty(t, account.UserAgent)
	assert.Empty(t, account.UserAgentOverride)

	ApplyFlagOverrides(&CommonFlags{UserAgent: "a", UserAgentOverride: "b"}, account)
	assert.Equal(t, "a", account.UserAgent)
	assert.Equal(t, "b", account.UserAgentOverride)
}

func TestApplyFlagOverridesEachField(t *testing.T) {
	cases := []struct {
		name  string
		flags CommonFlags
		want  cfg.IDPAccount
	}{
		{"app id", CommonFlags{AppID: "a"}, cfg.IDPAccount{AppID: "a"}},
		{"browser type", CommonFlags{BrowserType: "chrome"}, cfg.IDPAccount{BrowserType: "chrome"}},
		{"browser path", CommonFlags{BrowserExecutablePath: "/bin/b"}, cfg.IDPAccount{BrowserExecutablePath: "/bin/b"}},
		{"browser autofill", CommonFlags{BrowserAutoFill: true}, cfg.IDPAccount{BrowserAutoFill: true}},
		{"mfa ip", CommonFlags{MFAIPAddress: "1.2.3.4"}, cfg.IDPAccount{MFAIPAddress: "1.2.3.4"}},
		{"role arn", CommonFlags{RoleArn: "arn:r"}, cfg.IDPAccount{RoleARN: "arn:r"}},
		{"policy file", CommonFlags{PolicyFile: "p.json"}, cfg.IDPAccount{PolicyFile: "p.json"}},
		{"policy arns", CommonFlags{PolicyARNs: "arn:1,arn:2"}, cfg.IDPAccount{PolicyARNs: "arn:1,arn:2"}},
		{"resource id", CommonFlags{ResourceID: "res"}, cfg.IDPAccount{ResourceID: "res"}},
		{"subdomain", CommonFlags{Subdomain: "sub"}, cfg.IDPAccount{Subdomain: "sub"}},
		{"region", CommonFlags{Region: "ap-southeast-2"}, cfg.IDPAccount{Region: "ap-southeast-2"}},
		{"credentials file", CommonFlags{CredentialsFile: "/c"}, cfg.IDPAccount{CredentialsFile: "/c"}},
		{"saml cache", CommonFlags{SAMLCache: true}, cfg.IDPAccount{SAMLCache: true}},
		{"saml cache file", CommonFlags{SAMLCacheFile: "/s"}, cfg.IDPAccount{SAMLCacheFile: "/s"}},
		{"disable remember device", CommonFlags{DisableRememberDevice: true}, cfg.IDPAccount{DisableRememberDevice: true}},
		{"disable sessions", CommonFlags{DisableSessions: true}, cfg.IDPAccount{DisableSessions: true}},
		{"prompter", CommonFlags{Prompter: "pinentry"}, cfg.IDPAccount{Prompter: "pinentry"}},
		{"kc broker", CommonFlags{KCBroker: "broker"}, cfg.IDPAccount{KCBroker: "broker"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := &cfg.IDPAccount{}
			ApplyFlagOverrides(&tc.flags, got)
			assert.Equal(t, &tc.want, got)
		})
	}
}

func TestApplyFlagOverridesBooleansCannotBeCleared(t *testing.T) {
	// A false flag means "not given", so it never switches off a stored true.
	account := &cfg.IDPAccount{SkipVerify: true, SAMLCache: true, BrowserAutoFill: true, DisableSessions: true, DisableRememberDevice: true}
	ApplyFlagOverrides(&CommonFlags{}, account)
	assert.True(t, account.SkipVerify)
	assert.True(t, account.SAMLCache)
	assert.True(t, account.BrowserAutoFill)
	assert.True(t, account.DisableSessions)
	assert.True(t, account.DisableRememberDevice)
}

func TestApplyFlagOverridesZeroSessionDurationKeepsStored(t *testing.T) {
	account := &cfg.IDPAccount{SessionDuration: 900}
	ApplyFlagOverrides(&CommonFlags{SessionDuration: 0}, account)
	assert.Equal(t, 900, account.SessionDuration)
}

func TestApplyFlagOverridesIgnoresFlagsWithoutAccountField(t *testing.T) {
	// Password, MFAToken, ClientID etc. are consumed elsewhere and must not leak into the saved account.
	account := &cfg.IDPAccount{}
	ApplyFlagOverrides(&CommonFlags{Password: "pw", MFAToken: "123456", ClientID: "c", ClientSecret: "s", ConfigFile: "f", IdpAccount: "n"}, account)
	assert.Equal(t, &cfg.IDPAccount{}, account)
}
