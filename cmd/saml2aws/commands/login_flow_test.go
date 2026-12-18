//go:build !windows

package commands

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/awserr"
	"github.com/aws/aws-sdk-go/service/sts"
	"github.com/h2non/gock"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	saml2aws "github.com/versent/saml2aws/v2"
	"github.com/versent/saml2aws/v2/helper/credentials"
	"github.com/versent/saml2aws/v2/pkg/awsconfig"
	"github.com/versent/saml2aws/v2/pkg/cfg"
	"github.com/versent/saml2aws/v2/pkg/flags"
)

const stsHost = "https://sts.ap-southeast-2.amazonaws.com"

// mockAssumeRole registers the AWS endpoints a successful login talks to: the
// sign-in page used to list accounts, and STS.
func mockAssumeRole(t *testing.T, times int) {
	t.Helper()
	for i := 0; i < times; i++ {
		mockAWSSignIn(t)
	}
	gock.New(stsHost).Post("/").Times(times).Reply(200).BodyString(assumeRoleWithSAMLXML)
}

func TestLoginHappyPathSavesCredentials(t *testing.T) {
	defer gock.Off()
	e := newEnv(t)
	e.writeAccount(t, idpScript(t, assertionB64(t), 0))
	mockAssumeRole(t, 1)

	require.NoError(t, Login(e.loginFlags(nil)))
	assert.True(t, gock.IsDone(), "STS was not called")

	got, err := awsconfig.NewSharedCredentials("saml", e.credsFile).Load()
	require.NoError(t, err)
	assert.Equal(t, "AKIANEWKEY", got.AWSAccessKey)
	assert.Equal(t, "newsecret", got.AWSSecretKey)
	assert.Equal(t, "newtoken", got.AWSSessionToken)
	assert.Equal(t, "newtoken", got.AWSSecurityToken)
	assert.Equal(t, "arn:aws:sts::123456789012:assumed-role/admin/alice", got.PrincipalARN)
	assert.Equal(t, "ap-southeast-2", got.Region)
	assert.True(t, got.Expires.Equal(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)))
}

func TestLoginSkipsWhenCredentialsStillValid(t *testing.T) {
	defer gock.Off()
	e := newEnv(t)
	e.writeAccount(t, idpScript(t, assertionB64(t), 0))
	e.saveCreds(t, time.Now().Add(time.Hour))
	mockAssumeRole(t, 1)

	require.NoError(t, Login(e.loginFlags(nil)))
	assert.False(t, gock.IsDone(), "STS must not be called when the credentials are still valid")

	got, err := awsconfig.NewSharedCredentials("saml", e.credsFile).Load()
	require.NoError(t, err)
	assert.Equal(t, "AKIASAVED", got.AWSAccessKey)
}

func TestLoginForceRefreshesValidCredentials(t *testing.T) {
	defer gock.Off()
	e := newEnv(t)
	e.writeAccount(t, idpScript(t, assertionB64(t), 0))
	e.saveCreds(t, time.Now().Add(time.Hour))
	mockAssumeRole(t, 1)

	require.NoError(t, Login(e.loginFlags(func(lf *flags.LoginExecFlags) { lf.Force = true })))
	assert.True(t, gock.IsDone())
	got, err := awsconfig.NewSharedCredentials("saml", e.credsFile).Load()
	require.NoError(t, err)
	assert.Equal(t, "AKIANEWKEY", got.AWSAccessKey)
}

func TestLoginCredentialProcessPrintsValidCredentialsWithoutLoggingIn(t *testing.T) {
	defer gock.Off()
	e := newEnv(t)
	e.writeAccount(t, idpScript(t, assertionB64(t), 0))
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	e.saveCreds(t, expires)

	out := captureStdout(t, func() {
		require.NoError(t, Login(e.loginFlags(func(lf *flags.LoginExecFlags) { lf.CredentialProcess = true })))
	})

	var got map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	assert.EqualValues(t, 1, got["Version"])
	assert.Equal(t, "AKIASAVED", got["AccessKeyId"])
	assert.Equal(t, "savedsecret", got["SecretAccessKey"])
	assert.Equal(t, "savedtoken", got["SessionToken"])
	assert.Equal(t, expires.Format(time.RFC3339), got["Expiration"])
}

func TestLoginCredentialProcessWithCustomFileAlsoSavesCredentials(t *testing.T) {
	defer gock.Off()
	e := newEnv(t)
	// anything other than ~/.aws/credentials counts as a custom credentials file
	e.credsFile = filepath.Join(e.home, "custom-credentials")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", e.credsFile)
	e.writeAccount(t, idpScript(t, assertionB64(t), 0))
	mockAssumeRole(t, 1)

	out := captureStdout(t, func() {
		require.NoError(t, Login(e.loginFlags(func(lf *flags.LoginExecFlags) { lf.CredentialProcess = true })))
	})

	assert.Contains(t, out, `"AccessKeyId":"AKIANEWKEY"`)
	// the credentials file is not ~/.aws/credentials, so it is refreshed too
	got, err := awsconfig.NewSharedCredentials("saml", e.credsFile).Load()
	require.NoError(t, err)
	assert.Equal(t, "AKIANEWKEY", got.AWSAccessKey)
}

func TestLoginWritesSAMLCacheWhenEnabled(t *testing.T) {
	defer gock.Off()
	e := newEnv(t)
	cache := filepath.Join(e.home, "cache", "saml")
	e.writeAccount(t, idpScript(t, assertionB64(t), 0), "saml_cache = true", "saml_cache_file = "+cache)
	mockAssumeRole(t, 1)

	require.NoError(t, Login(e.loginFlags(nil)))

	raw, err := os.ReadFile(cache)
	require.NoError(t, err)
	assert.Equal(t, assertionB64(t), string(raw))
}

func TestLoginErrors(t *testing.T) {
	t.Run("invalid account", func(t *testing.T) {
		e := newEnv(t)
		require.NoError(t, os.WriteFile(e.config, []byte("[test]\nprovider = Shell\n"), 0o600))
		err := Login(e.loginFlags(nil))
		assert.ErrorContains(t, err, "Error building login details")
		assert.ErrorContains(t, err, "URL empty")
	})

	t.Run("idp script is not executable", func(t *testing.T) {
		e := newEnv(t)
		plain := filepath.Join(t.TempDir(), "plain")
		require.NoError(t, os.WriteFile(plain, []byte("x"), 0o600))
		e.writeAccount(t, plain)
		assert.ErrorContains(t, Login(e.loginFlags(nil)), "Error validating login details")
	})

	t.Run("idp script fails", func(t *testing.T) {
		e := newEnv(t)
		e.writeAccount(t, idpScript(t, "", 2))
		assert.ErrorContains(t, Login(e.loginFlags(nil)), "Error authenticating to IdP")
	})

	t.Run("assertion is not base64", func(t *testing.T) {
		e := newEnv(t)
		e.writeAccount(t, idpScript(t, "!!!not-base64!!!", 0))
		err := Login(e.loginFlags(nil))
		assert.ErrorContains(t, err, "Failed to assume role")
	})

	t.Run("sts rejects the assertion", func(t *testing.T) {
		defer gock.Off()
		e := newEnv(t)
		e.writeAccount(t, idpScript(t, assertionB64(t), 0))
		mockAWSSignIn(t)
		gock.New(stsHost).Post("/").Reply(403).BodyString(stsErrorXML("AccessDenied", "Not authorized"))
		err := Login(e.loginFlags(nil))
		assert.ErrorContains(t, err, "Error logging into AWS role using SAML assertion")
		assert.ErrorContains(t, err, "AccessDenied")
		// nothing was saved for the profile
		_, loadErr := awsconfig.NewSharedCredentials("saml", e.credsFile).Load()
		assert.NoError(t, loadErr)
		assert.True(t, awsconfig.NewSharedCredentials("saml", e.credsFile).Expired())
	})

	t.Run("keychain failure after authentication", func(t *testing.T) {
		e := newEnv(t)
		e.writeAccount(t, idpScript(t, assertionB64(t), 0))
		useCredentialsHelper(t, &memHelper{addErr: assert.AnError})
		lf := e.loginFlags(func(lf *flags.LoginExecFlags) { lf.CommonFlags.DisableKeychain = false })
		assert.ErrorContains(t, Login(lf), "Error storing password in keychain")
	})

	t.Run("saml cache directory cannot be written", func(t *testing.T) {
		e := newEnv(t)
		blocker := filepath.Join(e.home, "blocker")
		require.NoError(t, os.WriteFile(blocker, nil, 0o600))
		e.writeAccount(t, idpScript(t, assertionB64(t), 0), "saml_cache = true", "saml_cache_file = "+filepath.Join(blocker, "sub", "cache"))
		assert.ErrorContains(t, Login(e.loginFlags(nil)), "Could not write SAML cache")
	})
}

func TestBuildIdpAccount(t *testing.T) {
	e := newEnv(t)
	e.writeAccount(t, "https://idp.example.com")

	t.Run("flags override the stored account", func(t *testing.T) {
		lf := e.loginFlags(func(lf *flags.LoginExecFlags) {
			lf.CommonFlags.Username = "bob"
			lf.CommonFlags.Profile = "other"
		})
		acct, err := buildIdpAccount(lf)
		require.NoError(t, err)
		assert.Equal(t, "test", acct.Name)
		assert.Equal(t, "bob", acct.Username)
		assert.Equal(t, "other", acct.Profile)
		assert.Equal(t, "https://idp.example.com", acct.URL)
	})

	t.Run("validation failure is wrapped", func(t *testing.T) {
		lf := e.loginFlags(func(lf *flags.LoginExecFlags) { lf.CommonFlags.IdpProvider = "OneLogin" })
		_, err := buildIdpAccount(lf)
		assert.ErrorContains(t, err, "Failed to validate account")
	})

	t.Run("invalid prompter flag is rejected", func(t *testing.T) {
		lf := e.loginFlags(func(lf *flags.LoginExecFlags) { lf.CommonFlags.Prompter = "bogus" })
		_, err := buildIdpAccount(lf)
		assert.ErrorContains(t, err, "Prompter bogus is not valid")
	})
}

func TestResolveLoginDetailsPrecedence(t *testing.T) {
	newFlags := func(f func(*flags.CommonFlags)) *flags.LoginExecFlags {
		cf := &flags.CommonFlags{SkipPrompt: true, DisableKeychain: true}
		if f != nil {
			f(cf)
		}
		return &flags.LoginExecFlags{CommonFlags: cf}
	}

	t.Run("flags beat stored values", func(t *testing.T) {
		acct := &cfg.IDPAccount{URL: "https://idp", Username: "stored", Provider: "OneLogin"}
		lf := newFlags(func(cf *flags.CommonFlags) {
			cf.Username, cf.Password, cf.ClientID, cf.ClientSecret = "flag-user", "flag-pw", "cid", "csecret"
		})
		got, err := resolveLoginDetails(acct, lf)
		require.NoError(t, err)
		assert.Equal(t, "flag-user", got.Username)
		assert.Equal(t, "flag-pw", got.Password)
		assert.Equal(t, "cid", got.ClientID)
		assert.Equal(t, "csecret", got.ClientSecret)
	})

	t.Run("account mfa ip beats the flag", func(t *testing.T) {
		acct := &cfg.IDPAccount{MFAIPAddress: "10.0.0.1"}
		got, err := resolveLoginDetails(acct, newFlags(func(cf *flags.CommonFlags) { cf.MFAIPAddress = "10.0.0.2" }))
		require.NoError(t, err)
		assert.Equal(t, "10.0.0.1", got.MFAIPAddress)

		got, err = resolveLoginDetails(&cfg.IDPAccount{}, newFlags(func(cf *flags.CommonFlags) { cf.MFAIPAddress = "10.0.0.2" }))
		require.NoError(t, err)
		assert.Equal(t, "10.0.0.2", got.MFAIPAddress)
	})

	t.Run("download browser from flag or account", func(t *testing.T) {
		lf := newFlags(nil)
		lf.DownloadBrowser = true
		got, err := resolveLoginDetails(&cfg.IDPAccount{}, lf)
		require.NoError(t, err)
		assert.True(t, got.DownloadBrowser)

		got, err = resolveLoginDetails(&cfg.IDPAccount{DownloadBrowser: true}, newFlags(nil))
		require.NoError(t, err)
		assert.True(t, got.DownloadBrowser)

		got, err = resolveLoginDetails(&cfg.IDPAccount{}, newFlags(nil))
		require.NoError(t, err)
		assert.False(t, got.DownloadBrowser)
	})

	t.Run("kc broker and duo option are carried through", func(t *testing.T) {
		lf := newFlags(nil)
		lf.DuoMFAOption = "Duo Push"
		got, err := resolveLoginDetails(&cfg.IDPAccount{KCBroker: "broker"}, lf)
		require.NoError(t, err)
		assert.Equal(t, "broker", got.KCBroker)
		assert.Equal(t, "Duo Push", got.DuoMFAOption)
	})

	t.Run("credential process never prompts", func(t *testing.T) {
		sp := usePrompter(t, nil)
		lf := newFlags(func(cf *flags.CommonFlags) { cf.SkipPrompt = false })
		lf.CredentialProcess = true
		_, err := resolveLoginDetails(&cfg.IDPAccount{Provider: "KeyCloak"}, lf)
		require.NoError(t, err)
		assert.Empty(t, sp.asked)
	})

	t.Run("try-no-prompt skips prompting only with both username and password", func(t *testing.T) {
		sp := usePrompter(t, nil)
		lf := newFlags(func(cf *flags.CommonFlags) { cf.SkipPrompt = false; cf.Password = "pw" })
		lf.TryNoPrompt = true
		got, err := resolveLoginDetails(&cfg.IDPAccount{Provider: "KeyCloak", Username: "u"}, lf)
		require.NoError(t, err)
		assert.Equal(t, "pw", got.Password)
		assert.Empty(t, sp.asked)

		// without a password it falls through to the prompt
		lf = newFlags(func(cf *flags.CommonFlags) { cf.SkipPrompt = false })
		lf.TryNoPrompt = true
		_, err = resolveLoginDetails(&cfg.IDPAccount{Provider: "KeyCloak", Username: "u"}, lf)
		require.NoError(t, err)
		assert.Contains(t, sp.asked, "Password")
	})

	t.Run("prompting overrides the username and keeps the saved password on empty input", func(t *testing.T) {
		usePrompter(t, map[string]string{"Username": "typed-user", "Password": ""})
		h := &memHelper{store: map[string][2]string{"https://idp": {"stored-user", "stored-pw"}}}
		useCredentialsHelper(t, h)
		lf := newFlags(func(cf *flags.CommonFlags) { cf.SkipPrompt = false; cf.DisableKeychain = false })
		got, err := resolveLoginDetails(&cfg.IDPAccount{URL: "https://idp", Provider: "KeyCloak"}, lf)
		require.NoError(t, err)
		assert.Equal(t, "typed-user", got.Username)
		assert.Equal(t, "stored-pw", got.Password)
	})

	t.Run("shell provider is never prompted", func(t *testing.T) {
		sp := usePrompter(t, nil)
		lf := newFlags(func(cf *flags.CommonFlags) { cf.SkipPrompt = false })
		_, err := resolveLoginDetails(&cfg.IDPAccount{Provider: "Shell"}, lf)
		require.NoError(t, err)
		assert.Empty(t, sp.asked)
	})

	t.Run("saved keychain details are used and lookup errors are surfaced", func(t *testing.T) {
		useCredentialsHelper(t, &memHelper{store: map[string][2]string{"https://idp": {"kc-user", "kc-pw"}}})
		lf := newFlags(func(cf *flags.CommonFlags) { cf.DisableKeychain = false })
		got, err := resolveLoginDetails(&cfg.IDPAccount{URL: "https://idp", Provider: "KeyCloak"}, lf)
		require.NoError(t, err)
		assert.Equal(t, "kc-user", got.Username)
		assert.Equal(t, "kc-pw", got.Password)

		useCredentialsHelper(t, &memHelper{getErr: assert.AnError})
		_, err = resolveLoginDetails(&cfg.IDPAccount{URL: "https://idp", Provider: "KeyCloak"}, lf)
		assert.ErrorContains(t, err, "Error loading saved password")

		useCredentialsHelper(t, &memHelper{getErr: credentials.ErrCredentialsNotFound})
		_, err = resolveLoginDetails(&cfg.IDPAccount{URL: "https://idp", Provider: "KeyCloak"}, lf)
		assert.NoError(t, err, "a missing saved password is not an error")
	})
}

func TestResolveRoleAndSelectAwsRole(t *testing.T) {
	assertion := assertionB64(t)

	t.Run("selectAwsRole rejects undecodable assertions", func(t *testing.T) {
		_, err := selectAwsRole("!!!", cfg.NewIDPAccount())
		assert.ErrorContains(t, err, "Error decoding SAML assertion")
	})

	t.Run("selectAwsRole rejects non-SAML content", func(t *testing.T) {
		_, err := selectAwsRole("PGh0bWw+", cfg.NewIDPAccount())
		assert.Error(t, err)
	})

	t.Run("single role assertion needs no prompt", func(t *testing.T) {
		defer gock.Off()
		roles := []*saml2aws.AWSRole{{RoleARN: "arn:aws:iam::1:role/only", PrincipalARN: "arn:aws:iam::1:saml-provider/p"}}
		got, err := resolveRole(roles, assertion, cfg.NewIDPAccount())
		require.NoError(t, err)
		assert.Equal(t, roles[0], got)
	})

	t.Run("single role must match a configured role arn", func(t *testing.T) {
		roles := []*saml2aws.AWSRole{{RoleARN: "arn:aws:iam::1:role/only"}}
		acct := cfg.NewIDPAccount()
		acct.RoleARN = "arn:aws:iam::1:role/other"
		_, err := resolveRole(roles, assertion, acct)
		assert.Error(t, err)

		acct.RoleARN = "arn:aws:iam::1:role/only"
		got, err := resolveRole(roles, assertion, acct)
		require.NoError(t, err)
		assert.Equal(t, roles[0], got)
	})

	t.Run("no roles", func(t *testing.T) {
		_, err := resolveRole(nil, assertion, cfg.NewIDPAccount())
		assert.EqualError(t, err, "No roles available.")
	})

	t.Run("multiple roles with a configured role arn skip the prompt", func(t *testing.T) {
		defer gock.Off()
		mockAWSSignIn(t)
		sp := usePrompter(t, nil)
		acct := cfg.NewIDPAccount()
		acct.RoleARN = "arn:aws:iam::000000000002:role/Production"
		got, err := resolveRole(awsRolesForSAMLHTML(), assertion, acct)
		require.NoError(t, err)
		assert.Equal(t, "arn:aws:iam::000000000002:role/Production", got.RoleARN)
		assert.Equal(t, "arn:aws:iam::000000000002:saml-provider/test-idp", got.PrincipalARN)
		assert.Empty(t, sp.asked)
	})

	t.Run("multiple roles prompt for a selection", func(t *testing.T) {
		defer gock.Off()
		mockAWSSignIn(t)
		sp := usePrompter(t, nil)
		got, err := resolveRole(awsRolesForSAMLHTML(), assertion, cfg.NewIDPAccount())
		require.NoError(t, err)
		assert.Equal(t, []string{"Please choose the role"}, sp.asked)
		assert.NotEmpty(t, got.RoleARN)
	})

	t.Run("multiple roles with a bad assertion", func(t *testing.T) {
		_, err := resolveRole(awsRolesForSAMLHTML(), "!!!", cfg.NewIDPAccount())
		assert.ErrorContains(t, err, "Error decoding SAML assertion")
	})

	t.Run("aws sign-in page without accounts", func(t *testing.T) {
		defer gock.Off()
		gock.New("https://signin.aws.amazon.com").Post("/saml").Reply(200).BodyString("<html></html>")
		_, err := resolveRole(awsRolesForSAMLHTML(), assertion, cfg.NewIDPAccount())
		assert.Error(t, err)
	})
}

func TestLoginToStsUsingRole(t *testing.T) {
	role := &saml2aws.AWSRole{
		RoleARN:      "arn:aws:iam::123456789012:role/admin",
		PrincipalARN: "arn:aws:iam::123456789012:saml-provider/idp",
	}

	t.Run("maps the STS response", func(t *testing.T) {
		defer gock.Off()
		e := newEnv(t)
		_ = e
		mockAssumeRole(t, 1)
		acct := &cfg.IDPAccount{Region: "ap-southeast-2", SessionDuration: 900}
		got, err := loginToStsUsingRole(acct, role, "assertion")
		require.NoError(t, err)
		assert.Equal(t, "AKIANEWKEY", got.AWSAccessKey)
		assert.Equal(t, got.AWSSessionToken, got.AWSSecurityToken)
		assert.Equal(t, "ap-southeast-2", got.Region)
	})

	t.Run("sends policy arns and the inline policy", func(t *testing.T) {
		defer gock.Off()
		newEnv(t)
		policyFile := filepath.Join(t.TempDir(), "policy.json")
		require.NoError(t, os.WriteFile(policyFile, []byte(`{"Version":"2012-10-17"}`), 0o600))

		var body string
		gock.New(stsHost).Post("/").
			AddMatcher(func(req *http.Request, _ *gock.Request) (bool, error) {
				b, _ := io.ReadAll(req.Body)
				body = string(b)
				return true, nil
			}).
			Reply(200).BodyString(assumeRoleWithSAMLXML)

		acct := &cfg.IDPAccount{Region: "ap-southeast-2", SessionDuration: 3600, PolicyFile: policyFile, PolicyARNs: "arn:aws:iam::aws:policy/A,arn:aws:iam::aws:policy/B"}
		_, err := loginToStsUsingRole(acct, role, "assertion")
		require.NoError(t, err)

		q, err := url.ParseQuery(body)
		require.NoError(t, err)
		assert.Equal(t, "AssumeRoleWithSAML", q.Get("Action"))
		assert.Equal(t, role.RoleARN, q.Get("RoleArn"))
		assert.Equal(t, role.PrincipalARN, q.Get("PrincipalArn"))
		assert.Equal(t, "3600", q.Get("DurationSeconds"))
		assert.Equal(t, `{"Version":"2012-10-17"}`, q.Get("Policy"))
		assert.Equal(t, "arn:aws:iam::aws:policy/A", q.Get("PolicyArns.member.1.arn"))
		assert.Equal(t, "arn:aws:iam::aws:policy/B", q.Get("PolicyArns.member.2.arn"))
	})

	t.Run("missing policy file fails before calling STS", func(t *testing.T) {
		defer gock.Off()
		newEnv(t)
		acct := &cfg.IDPAccount{Region: "ap-southeast-2", PolicyFile: filepath.Join(t.TempDir(), "missing.json")}
		_, err := loginToStsUsingRole(acct, role, "assertion")
		assert.ErrorContains(t, err, "Failed to load supplimental policy file")
	})

	t.Run("sts error is wrapped", func(t *testing.T) {
		defer gock.Off()
		newEnv(t)
		gock.New(stsHost).Post("/").Reply(400).BodyString(stsErrorXML("InvalidIdentityToken", "bad token"))
		_, err := loginToStsUsingRole(&cfg.IDPAccount{Region: "ap-southeast-2", SessionDuration: 3600}, role, "assertion")
		assert.ErrorContains(t, err, "Error retrieving STS credentials using SAML")
		assert.ErrorContains(t, err, "InvalidIdentityToken")
	})

	t.Run("missing region is an error", func(t *testing.T) {
		newEnv(t)
		_, err := loginToStsUsingRole(&cfg.IDPAccount{}, role, "assertion")
		assert.Error(t, err)
	})
}

func TestIsDurationExceedsMaxError(t *testing.T) {
	assert.False(t, isDurationExceedsMaxError(assert.AnError))
	assert.False(t, isDurationExceedsMaxError(awsErr("AccessDenied", "DurationSeconds exceeds the MaxSessionDuration")))
	assert.False(t, isDurationExceedsMaxError(awsErr("ValidationError", "something else")))
	assert.True(t, isDurationExceedsMaxError(awsErr("ValidationError", "The requested DurationSeconds exceeds the MaxSessionDuration set for this role.")))
	// still recognised when wrapped
	assert.True(t, isDurationExceedsMaxError(errors.Wrap(awsErr("ValidationError", "DurationSeconds exceeds the MaxSessionDuration"), "ctx")))
}

func TestAssumeRoleWithSAMLKeepsOtherParametersOnRetry(t *testing.T) {
	svc := &stubSTS{maxDuration: 3600}
	in := samlInput(43200)
	in.Policy = aws.String("{}")
	in.PolicyArns = []*sts.PolicyDescriptorType{{Arn: aws.String("arn:aws:iam::aws:policy/A")}}

	_, err := assumeRoleWithSAML(svc, in)
	require.NoError(t, err)
	require.Len(t, svc.calls, 2)
	assert.Equal(t, "{}", aws.StringValue(svc.calls[1].Policy))
	assert.Len(t, svc.calls[1].PolicyArns, 1)
	assert.Equal(t, int64(43200), aws.Int64Value(in.DurationSeconds), "the caller's params are not mutated")
}

func TestCustomCredentialsFileUsesHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	got, err := CustomCredentialsFile(filepath.Join(home, ".aws", "credentials"))
	require.NoError(t, err)
	assert.False(t, got)
	got, err = CustomCredentialsFile(filepath.Join(home, "elsewhere"))
	require.NoError(t, err)
	assert.True(t, got)
}

func TestCustomCredentialsFileWithoutHome(t *testing.T) {
	t.Setenv("HOME", "")
	_, err := CustomCredentialsFile("/x")
	assert.Error(t, err)
}

func TestPrintCredentialProcess(t *testing.T) {
	out := captureStdout(t, func() {
		require.NoError(t, PrintCredentialProcess(&awsconfig.AWSCredentials{
			AWSAccessKey: "a", AWSSecretKey: "s", AWSSessionToken: "t",
			Expires: time.Date(2030, 5, 6, 7, 8, 9, 0, time.UTC),
		}))
	})
	assert.JSONEq(t, `{"Version":1,"AccessKeyId":"a","SecretAccessKey":"s","SessionToken":"t","Expiration":"2030-05-06T07:08:09Z"}`, out)
}

func awsErr(code, msg string) error { return awserr.New(code, msg, nil) }
