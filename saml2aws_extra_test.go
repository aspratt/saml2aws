package saml2aws

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/pkg/cfg"
	"github.com/versent/saml2aws/v2/pkg/creds"
	"github.com/versent/saml2aws/v2/pkg/prompter"
)

type stubPrompter struct {
	choices   map[string]string
	chooseErr error
	strings   map[string]string
	password  map[string]string
	asked     []string
}

func (s *stubPrompter) RequestSecurityCode(string) string { return "" }
func (s *stubPrompter) ChooseWithDefault(pr, def string, opts []string) (string, error) {
	s.asked = append(s.asked, pr)
	if s.chooseErr != nil {
		return "", s.chooseErr
	}
	if v, ok := s.choices[pr]; ok {
		return v, nil
	}
	return def, nil
}
func (s *stubPrompter) Choose(string, []string) int  { return 0 }
func (s *stubPrompter) StringRequired(string) string { return "" }
func (s *stubPrompter) String(pr, def string) string {
	if v, ok := s.strings[pr]; ok {
		return v
	}
	return def
}
func (s *stubPrompter) Password(pr string) string { return s.password[pr] }
func (s *stubPrompter) Display(string)            {}

func withPrompter(t *testing.T, p prompter.Prompter) {
	t.Helper()
	old := prompter.ActivePrompter
	prompter.SetPrompter(p)
	t.Cleanup(func() { prompter.SetPrompter(old) })
}

func TestNewSAMLClientDispatchAllProviders(t *testing.T) {
	for _, name := range append(MFAsByProvider.Names(), "Shell") {
		name := name
		t.Run(name, func(t *testing.T) {
			mfas := MFAsByProvider.Mfas(name)
			mfa := ""
			if len(mfas) > 0 {
				mfa = mfas[0]
			}
			acct := &cfg.IDPAccount{Provider: name, MFA: mfa, URL: "https://id.example.com", Username: "u"}
			client, err := NewSAMLClient(acct)
			if err != nil {
				assert.NotContains(t, err.Error(), "Invalid provider")
				assert.NotContains(t, err.Error(), "Invalid MFA type")
				return
			}
			assert.NotNil(t, client)
		})
	}
}

func TestNewSAMLClientInvalidMFAAllProviders(t *testing.T) {
	for _, name := range MFAsByProvider.Names() {
		if name == "Browser" {
			continue
		}
		name := name
		t.Run(name, func(t *testing.T) {
			_, err := NewSAMLClient(&cfg.IDPAccount{Provider: name, MFA: "no-such-mfa"})
			assert.ErrorContains(t, err, "Invalid MFA type: no-such-mfa")
		})
	}
}

func TestNewSAMLClientEmptyProvider(t *testing.T) {
	_, err := NewSAMLClient(&cfg.IDPAccount{})
	assert.ErrorContains(t, err, "Invalid provider: ")
}

func TestErrMissingElementError(t *testing.T) {
	assert.Equal(t, "missing Assertion element", ErrMissingElement{Tag: "Assertion"}.Error())
	assert.Equal(t, "missing Foo attribute on Bar element", ErrMissingElement{Tag: "Bar", Attribute: "Foo"}.Error())
	assert.Equal(t, "missing "+assertionTag+" element", ErrMissingAssertion.Error())
}

func TestChildPath(t *testing.T) {
	assert.Equal(t, "./Tag", childPath("", "Tag"))
	assert.Equal(t, "./saml2:Tag", childPath("saml2", "Tag"))
}

func TestInvalidMFA(t *testing.T) {
	assert.False(t, invalidMFA("Okta", "PUSH"))
	assert.True(t, invalidMFA("Okta", "bogus"))
	assert.True(t, invalidMFA("Unknown", "Auto"))
}

func TestPromptForConfigurationDetails(t *testing.T) {
	sp := &stubPrompter{
		choices: map[string]string{"Please choose a provider:": "Okta", "Please choose an MFA": "PUSH"},
		strings: map[string]string{"AWS Profile": "prof", "URL": "https://x.example.com", "Username": "bob"},
	}
	withPrompter(t, sp)
	acct := &cfg.IDPAccount{}
	require.NoError(t, PromptForConfigurationDetails(acct))
	assert.Equal(t, "Okta", acct.Provider)
	assert.Equal(t, "PUSH", acct.MFA)
	assert.Equal(t, "prof", acct.Profile)
	assert.Equal(t, "https://x.example.com", acct.URL)
	assert.Equal(t, "bob", acct.Username)
}

func TestPromptForConfigurationDetailsSingleMFAAndExtras(t *testing.T) {
	cases := map[string]func(*testing.T, *cfg.IDPAccount){
		"F5APM": func(t *testing.T, a *cfg.IDPAccount) { assert.Equal(t, "res", a.ResourceID) },
		"OneLogin": func(t *testing.T, a *cfg.IDPAccount) {
			assert.Equal(t, "app", a.AppID)
			assert.Equal(t, "sub", a.Subdomain)
		},
		"AzureAD": func(t *testing.T, a *cfg.IDPAccount) { assert.Equal(t, "app", a.AppID) },
		"Auth0":   func(t *testing.T, a *cfg.IDPAccount) { assert.Equal(t, "Auto", a.MFA) },
		"Shell":   func(t *testing.T, a *cfg.IDPAccount) { assert.Equal(t, "", a.MFA) },
	}
	for provider, check := range cases {
		provider, check := provider, check
		t.Run(provider, func(t *testing.T) {
			withPrompter(t, &stubPrompter{
				choices: map[string]string{"Please choose a provider:": provider},
				strings: map[string]string{"Resource ID": "res", "App ID": "app", "Subdomain": "sub"},
			})
			acct := &cfg.IDPAccount{}
			require.NoError(t, PromptForConfigurationDetails(acct))
			check(t, acct)
		})
	}
}

func TestPromptForConfigurationDetailsErrors(t *testing.T) {
	withPrompter(t, &stubPrompter{chooseErr: errors.New("boom")})
	err := PromptForConfigurationDetails(&cfg.IDPAccount{})
	assert.ErrorContains(t, err, "error selecting provider file")

	withPrompter(t, &failOnMFA{})
	err = PromptForConfigurationDetails(&cfg.IDPAccount{})
	assert.ErrorContains(t, err, "error selecting mfa")
}

type failOnMFA struct{ stubPrompter }

func (f *failOnMFA) ChooseWithDefault(pr, def string, opts []string) (string, error) {
	if pr == "Please choose a provider:" {
		return "Okta", nil
	}
	return "", errors.New("mfa boom")
}

func TestPromptForLoginDetails(t *testing.T) {
	withPrompter(t, &stubPrompter{
		strings:  map[string]string{"Username": "alice"},
		password: map[string]string{"Password": "pw", "Client ID": "cid", "Client Secret": "sec"},
	})
	ld := &creds.LoginDetails{}
	require.NoError(t, PromptForLoginDetails(ld, "Okta"))
	assert.Equal(t, "alice", ld.Username)
	assert.Equal(t, "pw", ld.Password)
	assert.Empty(t, ld.ClientID)

	ld = &creds.LoginDetails{Password: "saved"}
	withPrompter(t, &stubPrompter{})
	require.NoError(t, PromptForLoginDetails(ld, "Okta"))
	assert.Equal(t, "saved", ld.Password)
}

func TestPromptForLoginDetailsOneLogin(t *testing.T) {
	withPrompter(t, &stubPrompter{
		password: map[string]string{"Client ID": "cid", "Client Secret": "sec"},
	})
	ld := &creds.LoginDetails{}
	require.NoError(t, PromptForLoginDetails(ld, "OneLogin"))
	assert.Equal(t, "cid", ld.ClientID)
	assert.Equal(t, "sec", ld.ClientSecret)

	ld = &creds.LoginDetails{ClientID: "keep", ClientSecret: "keep2"}
	require.NoError(t, PromptForLoginDetails(ld, "OneLogin"))
	assert.Equal(t, "keep", ld.ClientID)
	assert.Equal(t, "keep2", ld.ClientSecret)
}

func TestPromptForAWSRoleSelection(t *testing.T) {
	r1 := &AWSRole{Name: "admin", RoleARN: "arn:aws:iam::111111111111:role/admin"}
	r2 := &AWSRole{Name: "dev", RoleARN: "arn:aws:iam::222222222222:role/dev"}
	accts := []*AWSAccount{
		{Name: "prod", Roles: []*AWSRole{r1}},
		{Name: "acme", Roles: []*AWSRole{r2}},
	}
	withPrompter(t, &stubPrompter{choices: map[string]string{"Please choose the role": "prod / admin"}})
	got, err := PromptForAWSRoleSelection(accts)
	require.NoError(t, err)
	assert.Same(t, r1, got)

	withPrompter(t, &stubPrompter{})
	got, err = PromptForAWSRoleSelection(accts)
	require.NoError(t, err)
	assert.Same(t, r2, got, "default is first sorted option")

	withPrompter(t, &stubPrompter{chooseErr: errors.New("nope")})
	_, err = PromptForAWSRoleSelection(accts)
	assert.ErrorContains(t, err, "Role selection failed")
}
