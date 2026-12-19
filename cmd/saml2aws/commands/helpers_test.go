//go:build !windows

package commands

import (
	b64 "encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	homedir "github.com/mitchellh/go-homedir"
	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/helper/credentials"
	"github.com/versent/saml2aws/v2/pkg/awsconfig"
	"github.com/versent/saml2aws/v2/pkg/flags"
	"github.com/versent/saml2aws/v2/pkg/prompter"
)

// memHelper is an in-memory credentials store so tests never touch the real keyring.
type memHelper struct {
	supports bool
	store    map[string][2]string
	getErr   error
	addErr   error
}

func (m *memHelper) Add(c *credentials.Credentials) error {
	if m.addErr != nil {
		return m.addErr
	}
	if m.store == nil {
		m.store = map[string][2]string{}
	}
	m.store[c.ServerURL] = [2]string{c.Username, c.Secret}
	return nil
}
func (m *memHelper) Delete(string) error { return nil }
func (m *memHelper) Get(url string) (string, string, error) {
	if m.getErr != nil {
		return "", "", m.getErr
	}
	v, ok := m.store[url]
	if !ok {
		return "", "", credentials.ErrCredentialsNotFound
	}
	return v[0], v[1], nil
}
func (m *memHelper) SupportsCredentialStorage() bool { return m.supports }

func useCredentialsHelper(t *testing.T, h credentials.Helper) {
	t.Helper()
	prev := credentials.CurrentHelper
	credentials.CurrentHelper = h
	t.Cleanup(func() { credentials.CurrentHelper = prev })
}

// scriptedPrompter answers prompts from a map keyed by prompt text; unknown
// prompts get the default, or the empty string.
type scriptedPrompter struct {
	answers map[string]string
	asked   []string
}

func (s *scriptedPrompter) answer(p, def string) string {
	s.asked = append(s.asked, p)
	if v, ok := s.answers[p]; ok {
		return v
	}
	return def
}
func (s *scriptedPrompter) RequestSecurityCode(p string) string { return s.answer(p, "") }
func (s *scriptedPrompter) ChooseWithDefault(p, d string, o []string) (string, error) {
	return s.answer(p, d), nil
}
func (s *scriptedPrompter) Choose(p string, o []string) int { return 0 }
func (s *scriptedPrompter) StringRequired(p string) string  { return s.answer(p, "") }
func (s *scriptedPrompter) String(p, d string) string       { return s.answer(p, d) }
func (s *scriptedPrompter) Password(p string) string        { return s.answer(p, "") }
func (s *scriptedPrompter) Display(string)                  {}

func usePrompter(t *testing.T, answers map[string]string) *scriptedPrompter {
	t.Helper()
	prev := prompter.ActivePrompter
	sp := &scriptedPrompter{answers: answers}
	prompter.SetPrompter(sp)
	t.Cleanup(func() { prompter.SetPrompter(prev) })
	return sp
}

// env describes an isolated user environment for command tests.
type env struct {
	home      string
	config    string // saml2aws config file
	credsFile string // aws credentials file
}

// newEnv isolates HOME, the AWS SDK's config discovery and the credential
// store, and writes a saml2aws config with one account ("test") that uses the
// Shell provider so the IdP step is a local script.
func newEnv(t *testing.T) *env {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	prevCache := homedir.DisableCache
	homedir.DisableCache = true
	t.Cleanup(func() { homedir.DisableCache = prevCache })

	for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE"} {
		t.Setenv(k, "")
	}
	e := &env{
		home:      home,
		config:    filepath.Join(home, "saml2aws"),
		credsFile: filepath.Join(home, ".aws", "credentials"),
	}
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", e.credsFile)
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(home, ".aws", "config"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	t.Setenv("AWS_REGION", "ap-southeast-2")
	t.Setenv("AWS_STS_REGIONAL_ENDPOINTS", "regional")
	useCredentialsHelper(t, &memHelper{})
	return e
}

// writeAccount writes the "test" account to the config file. extra lines are
// appended verbatim to the account section.
func (e *env) writeAccount(t *testing.T, url string, extra ...string) {
	t.Helper()
	body := fmt.Sprintf("[test]\nurl = %s\nusername = alice\nprovider = Shell\nmfa = none\naws_profile = saml\nregion = ap-southeast-2\naws_session_duration = 3600\ncredentials_file = %s\nrole_arn = arn:aws:iam::123123123123:role/AWS-Admin-CloudOPSBuild\n%s\n",
		url, e.credsFile, strings.Join(extra, "\n"))
	require.NoError(t, os.WriteFile(e.config, []byte(body), 0o600))
}

// idpScript writes an executable that prints output and returns its path.
func idpScript(t *testing.T, output string, exit int) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "idp.sh")
	body := fmt.Sprintf("#!/bin/sh\nprintf %%s '%s'\nexit %d\n", output, exit)
	require.NoError(t, os.WriteFile(p, []byte(body), 0o700))
	return p
}

func (e *env) loginFlags(extra func(*flags.LoginExecFlags)) *flags.LoginExecFlags {
	lf := &flags.LoginExecFlags{CommonFlags: &flags.CommonFlags{
		ConfigFile:      e.config,
		IdpAccount:      "test",
		SkipPrompt:      true,
		DisableKeychain: true,
	}}
	if extra != nil {
		extra(lf)
	}
	return lf
}

// saveCreds stores credentials for the "saml" profile that expire at expires.
func (e *env) saveCreds(t *testing.T, expires time.Time) {
	t.Helper()
	p := awsconfig.NewSharedCredentials("saml", e.credsFile)
	require.NoError(t, p.Save(&awsconfig.AWSCredentials{
		AWSAccessKey: "AKIASAVED", AWSSecretKey: "savedsecret", AWSSessionToken: "savedtoken",
		AWSSecurityToken: "savedtoken", PrincipalARN: "arn:aws:sts::1:assumed-role/r/alice", Expires: expires,
	}))
}

func assertionB64(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../../testdata/assertion.xml")
	require.NoError(t, err)
	return b64.StdEncoding.EncodeToString(data)
}

const assumeRoleWithSAMLXML = `<AssumeRoleWithSAMLResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithSAMLResult>` +
	`<Credentials><AccessKeyId>AKIANEWKEY</AccessKeyId><SecretAccessKey>newsecret</SecretAccessKey><SessionToken>newtoken</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials>` +
	`<AssumedRoleUser><Arn>arn:aws:sts::123456789012:assumed-role/admin/alice</Arn><AssumedRoleId>ID:alice</AssumedRoleId></AssumedRoleUser>` +
	`</AssumeRoleWithSAMLResult></AssumeRoleWithSAMLResponse>`

const callerIdentityXML = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult>` +
	`<Arn>arn:aws:sts::123456789012:assumed-role/admin/alice</Arn><UserId>ID:alice</UserId><Account>123456789012</Account>` +
	`</GetCallerIdentityResult></GetCallerIdentityResponse>`

func stsErrorXML(code, msg string) string {
	return fmt.Sprintf(`<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>%s</Code><Message>%s</Message></Error><RequestId>req</RequestId></ErrorResponse>`, code, msg)
}
