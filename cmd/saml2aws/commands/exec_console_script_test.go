//go:build !windows

package commands

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/h2non/gock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/pkg/awsconfig"
	"github.com/versent/saml2aws/v2/pkg/cfg"
	"github.com/versent/saml2aws/v2/pkg/flags"
)

func mockCallerIdentity(status int, body string) {
	gock.New(stsHost).Post("/").Reply(status).BodyString(body)
}

func TestCheckToken(t *testing.T) {
	t.Run("valid token", func(t *testing.T) {
		defer gock.Off()
		e := newEnv(t)
		e.saveCreds(t, time.Now().Add(time.Hour))
		mockCallerIdentity(200, callerIdentityXML)
		ok, err := checkToken("saml")
		require.NoError(t, err)
		assert.True(t, ok)
		assert.True(t, gock.IsDone())
	})

	t.Run("expired token means login is needed, not failure", func(t *testing.T) {
		defer gock.Off()
		e := newEnv(t)
		e.saveCreds(t, time.Now().Add(time.Hour))
		// the SDK treats ExpiredToken as retryable, so allow more than one call
		gock.New(stsHost).Post("/").Persist().Reply(403).BodyString(stsErrorXML("ExpiredToken", "The security token included in the request is expired"))
		ok, err := checkToken("saml")
		require.NoError(t, err)
		assert.False(t, ok)
	})

	t.Run("other aws errors are returned", func(t *testing.T) {
		defer gock.Off()
		e := newEnv(t)
		e.saveCreds(t, time.Now().Add(time.Hour))
		mockCallerIdentity(403, stsErrorXML("AccessDenied", "nope"))
		ok, err := checkToken("saml")
		assert.False(t, ok)
		assert.ErrorContains(t, err, "AccessDenied")
	})

	t.Run("a profile with no credentials means login is needed", func(t *testing.T) {
		e := newEnv(t)
		e.saveCreds(t, time.Now().Add(time.Hour))
		ok, err := checkToken("no-such-profile")
		assert.NoError(t, err)
		assert.False(t, ok)
	})
}

func TestExec(t *testing.T) {
	run := func(t *testing.T, e *env, out string, lf *flags.LoginExecFlags) error {
		t.Helper()
		return Exec(lf, []string{"sh", "-c", `printf '%s|%s|%s|%s' "$AWS_ACCESS_KEY_ID" "$AWS_PROFILE" "$AWS_SESSION_TOKEN" "$AWS_CREDENTIAL_EXPIRATION" > "$1"`, "sh", out})
	}

	t.Run("requires a command", func(t *testing.T) {
		e := newEnv(t)
		assert.EqualError(t, Exec(e.loginFlags(nil), nil), "Command to execute required")
	})

	t.Run("runs the command with the credentials in its environment", func(t *testing.T) {
		defer gock.Off()
		e := newEnv(t)
		e.writeAccount(t, "https://idp.example.com")
		expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
		e.saveCreds(t, expires)
		mockCallerIdentity(200, callerIdentityXML)

		out := filepath.Join(t.TempDir(), "env.txt")
		require.NoError(t, run(t, e, out, e.loginFlags(nil)))

		got, err := os.ReadFile(out)
		require.NoError(t, err)
		assert.Equal(t, "AKIASAVED|saml|savedtoken|"+expires.Format(time.RFC3339), string(got))
	})

	t.Run("expired credentials are refused", func(t *testing.T) {
		e := newEnv(t)
		e.writeAccount(t, "https://idp.example.com")
		e.saveCreds(t, time.Now().Add(-time.Minute))
		err := run(t, e, filepath.Join(t.TempDir(), "out"), e.loginFlags(nil))
		assert.EqualError(t, err, "error aws credentials have expired")
	})

	t.Run("a rejected token that cannot be validated is an error", func(t *testing.T) {
		defer gock.Off()
		e := newEnv(t)
		e.writeAccount(t, "https://idp.example.com")
		e.saveCreds(t, time.Now().Add(time.Hour))
		mockCallerIdentity(403, stsErrorXML("AccessDenied", "nope"))
		err := run(t, e, filepath.Join(t.TempDir(), "out"), e.loginFlags(nil))
		assert.ErrorContains(t, err, "error validating token")
	})

	t.Run("invalid account", func(t *testing.T) {
		e := newEnv(t)
		require.NoError(t, os.WriteFile(e.config, []byte("[test]\nprovider = Shell\n"), 0o600))
		err := run(t, e, "x", e.loginFlags(nil))
		assert.ErrorContains(t, err, "error building login details")
	})

	t.Run("a command that fails reports its exit status", func(t *testing.T) {
		defer gock.Off()
		e := newEnv(t)
		e.writeAccount(t, "https://idp.example.com")
		e.saveCreds(t, time.Now().Add(time.Hour))
		mockCallerIdentity(200, callerIdentityXML)
		err := Exec(e.loginFlags(nil), []string{"sh", "-c", "exit 7"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exit status 7")
	})
}

func TestAssumeRoleWithProfileErrors(t *testing.T) {
	t.Run("caller identity failure is returned", func(t *testing.T) {
		defer gock.Off()
		e := newEnv(t)
		require.NoError(t, os.MkdirAll(filepath.Dir(e.credsFile), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(e.home, ".aws", "config"),
			[]byte("[profile target]\naws_access_key_id = AKIATARGET\naws_secret_access_key = targetsecret\nregion = ap-southeast-2\n"), 0o600))
		mockCallerIdentity(403, stsErrorXML("AccessDenied", "nope"))
		_, err := assumeRoleWithProfile("target", 3600)
		assert.ErrorContains(t, err, "AccessDenied")
	})
}

func TestScript(t *testing.T) {
	t.Run("prints an export script for the profile", func(t *testing.T) {
		e := newEnv(t)
		e.writeAccount(t, "https://idp.example.com")
		expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
		e.saveCreds(t, expires)

		out := captureStdout(t, func() {
			require.NoError(t, Script(e.loginFlags(nil), "bash"))
		})
		assert.Contains(t, out, "export AWS_ACCESS_KEY_ID=AKIASAVED\n")
		assert.Contains(t, out, "export AWS_SECRET_ACCESS_KEY=savedsecret\n")
		assert.Contains(t, out, "export AWS_SESSION_TOKEN=savedtoken\n")
		assert.Contains(t, out, "export SAML2AWS_PROFILE=saml\n")
		assert.Contains(t, out, "export AWS_CREDENTIAL_EXPIRATION="+expires.Local().Format(time.RFC3339)+"\n")
	})

	t.Run("fish and powershell templates quote their values", func(t *testing.T) {
		e := newEnv(t)
		e.writeAccount(t, "https://idp.example.com")
		e.saveCreds(t, time.Now().Add(time.Hour))

		fish := captureStdout(t, func() { require.NoError(t, Script(e.loginFlags(nil), "fish")) })
		assert.Contains(t, fish, "set -gx AWS_ACCESS_KEY_ID AKIASAVED\n")
		ps := captureStdout(t, func() { require.NoError(t, Script(e.loginFlags(nil), "powershell")) })
		assert.Contains(t, ps, "$env:AWS_ACCESS_KEY_ID='AKIASAVED'\n")
		env := captureStdout(t, func() { require.NoError(t, Script(e.loginFlags(nil), "env")) })
		assert.Contains(t, env, "AWS_ACCESS_KEY_ID=AKIASAVED\n")
		assert.NotContains(t, env, "export")
	})

	t.Run("expired credentials are refused", func(t *testing.T) {
		e := newEnv(t)
		e.writeAccount(t, "https://idp.example.com")
		e.saveCreds(t, time.Now().Add(-time.Hour))
		out := captureStdout(t, func() {
			assert.EqualError(t, Script(e.loginFlags(nil), "bash"), "error aws credentials have expired")
		})
		assert.Empty(t, out, "no credentials may be printed")
	})

	t.Run("unknown shell fails instead of printing nothing", func(t *testing.T) {
		e := newEnv(t)
		e.writeAccount(t, "https://idp.example.com")
		e.saveCreds(t, time.Now().Add(time.Hour))
		out := captureStdout(t, func() {
			assert.ErrorContains(t, Script(e.loginFlags(nil), "tcsh"), "error generating template")
		})
		assert.NotContains(t, out, "AKIASAVED")
	})

	t.Run("invalid account", func(t *testing.T) {
		e := newEnv(t)
		require.NoError(t, os.WriteFile(e.config, []byte("[test]\nprovider = Shell\n"), 0o600))
		assert.ErrorContains(t, Script(e.loginFlags(nil), "bash"), "error building login details")
	})
}

func TestBuildTmplPowershellAndUnknown(t *testing.T) {
	data := struct {
		ProfileName string
		*awsconfig.AWSCredentials
	}{"p", &awsconfig.AWSCredentials{AWSAccessKey: "a", AWSSecretKey: "s", AWSSessionToken: "t", AWSSecurityToken: "t", Expires: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)}}

	out, err := buildTmpl("powershell", data)
	require.NoError(t, err)
	assert.Equal(t, "$env:AWS_ACCESS_KEY_ID='a'\n$env:AWS_SECRET_ACCESS_KEY='s'\n$env:AWS_SESSION_TOKEN='t'\n$env:AWS_SECURITY_TOKEN='t'\n$env:SAML2AWS_PROFILE='p'\n$env:AWS_CREDENTIAL_EXPIRATION='2030-01-02T03:04:05Z'\n", out)

	_, err = buildTmpl("csh", data)
	assert.Error(t, err)
}

func TestConsole(t *testing.T) {
	const signinTokenBody = `{"SigninToken":"tok/with+chars"}`

	newConsoleFlags := func(e *env, link bool, extra func(*flags.LoginExecFlags)) *flags.ConsoleFlags {
		return &flags.ConsoleFlags{LoginExecFlags: e.loginFlags(extra), Link: link}
	}

	t.Run("prints the federated login link", func(t *testing.T) {
		defer gock.Off()
		e := newEnv(t)
		e.writeAccount(t, "https://idp.example.com")
		e.saveCreds(t, time.Now().Add(time.Hour))
		mockCallerIdentity(200, callerIdentityXML)

		var query string
		gock.New("https://signin.aws.amazon.com").Get("/federation").
			AddMatcher(func(req *http.Request, _ *gock.Request) (bool, error) {
				query = req.URL.RawQuery
				return true, nil
			}).
			Reply(200).BodyString(signinTokenBody)

		out := captureStdout(t, func() { require.NoError(t, Console(newConsoleFlags(e, true, nil))) })

		link := strings.TrimSpace(out)
		u, err := url.Parse(link)
		require.NoError(t, err)
		assert.Equal(t, "signin.aws.amazon.com", u.Host)
		assert.Equal(t, "login", u.Query().Get("Action"))
		assert.Equal(t, "saml2aws", u.Query().Get("Issuer"))
		assert.Equal(t, "https://console.aws.amazon.com/", u.Query().Get("Destination"))
		assert.Equal(t, "tok/with+chars", u.Query().Get("SigninToken"))

		// the saved session was presented to the federation endpoint
		q, err := url.ParseQuery(query)
		require.NoError(t, err)
		assert.Equal(t, "getSigninToken", q.Get("Action"))
		assert.JSONEq(t, `{"sessionId":"AKIASAVED","sessionKey":"savedsecret","sessionToken":"savedtoken"}`, q.Get("Session"))
	})

	t.Run("federation endpoint failure is reported", func(t *testing.T) {
		defer gock.Off()
		e := newEnv(t)
		e.writeAccount(t, "https://idp.example.com")
		e.saveCreds(t, time.Now().Add(time.Hour))
		mockCallerIdentity(200, callerIdentityXML)
		gock.New("https://signin.aws.amazon.com").Get("/federation").Reply(503)

		err := Console(newConsoleFlags(e, true, nil))
		assert.ErrorContains(t, err, "Call to getSigninToken failed")
	})

	t.Run("malformed federation response is an error", func(t *testing.T) {
		defer gock.Off()
		e := newEnv(t)
		e.writeAccount(t, "https://idp.example.com")
		e.saveCreds(t, time.Now().Add(time.Hour))
		mockCallerIdentity(200, callerIdentityXML)
		gock.New("https://signin.aws.amazon.com").Get("/federation").Reply(200).BodyString("<html>")
		assert.Error(t, Console(newConsoleFlags(e, true, nil)))
	})

	t.Run("missing SigninToken in federation response returns error", func(t *testing.T) {
		defer gock.Off()
		e := newEnv(t)
		e.writeAccount(t, "https://idp.example.com")
		e.saveCreds(t, time.Now().Add(time.Hour))
		mockCallerIdentity(200, callerIdentityXML)
		gock.New("https://signin.aws.amazon.com").Get("/federation").Reply(200).BodyString(`{"Other":"value"}`)
		assert.ErrorContains(t, Console(newConsoleFlags(e, true, nil)), "SigninToken")
	})

	t.Run("expired credentials trigger a login first", func(t *testing.T) {
		defer gock.Off()
		e := newEnv(t)
		e.writeAccount(t, idpScript(t, assertionB64(t), 0))
		e.saveCreds(t, time.Now().Add(-time.Hour))
		mockAssumeRole(t, 1)
		gock.New("https://signin.aws.amazon.com").Get("/federation").Reply(200).BodyString(signinTokenBody)

		out := captureStdout(t, func() { require.NoError(t, Console(newConsoleFlags(e, true, nil))) })
		assert.Contains(t, out, "SigninToken=tok%2Fwith%2Bchars")
		assert.True(t, gock.IsDone())
		got, err := awsconfig.NewSharedCredentials("saml", e.credsFile).Load()
		require.NoError(t, err)
		assert.Equal(t, "AKIANEWKEY", got.AWSAccessKey)
	})

	t.Run("force login ignores valid credentials", func(t *testing.T) {
		defer gock.Off()
		e := newEnv(t)
		e.writeAccount(t, idpScript(t, assertionB64(t), 0))
		e.saveCreds(t, time.Now().Add(time.Hour))
		mockAssumeRole(t, 1)
		gock.New("https://signin.aws.amazon.com").Get("/federation").Reply(200).BodyString(signinTokenBody)

		_ = captureStdout(t, func() {
			require.NoError(t, Console(newConsoleFlags(e, true, func(lf *flags.LoginExecFlags) { lf.Force = true })))
		})
		assert.True(t, gock.IsDone())
	})

	t.Run("login failure is wrapped with the profile", func(t *testing.T) {
		e := newEnv(t)
		e.writeAccount(t, idpScript(t, "", 1))
		e.saveCreds(t, time.Now().Add(-time.Hour))
		err := Console(newConsoleFlags(e, true, func(lf *flags.LoginExecFlags) { lf.ExecProfile = "target" }))
		assert.ErrorContains(t, err, "error loading credentials for profile: target")
	})

	t.Run("invalid account", func(t *testing.T) {
		e := newEnv(t)
		require.NoError(t, os.WriteFile(e.config, []byte("[test]\nprovider = Shell\n"), 0o600))
		assert.ErrorContains(t, Console(newConsoleFlags(e, true, nil)), "error building login details")
	})
}

func TestLoadOrLoginErrorsOnUnreadableCredentials(t *testing.T) {
	e := newEnv(t)
	e.writeAccount(t, "https://idp.example.com")
	require.NoError(t, os.MkdirAll(filepath.Dir(e.credsFile), 0o700))
	require.NoError(t, os.WriteFile(e.credsFile, []byte("[saml\nbroken"), 0o600))

	acct := &cfg.IDPAccount{Profile: "saml"}
	cf := &flags.ConsoleFlags{LoginExecFlags: e.loginFlags(nil)}
	_, err := loadOrLogin(acct, awsconfig.NewSharedCredentials("saml", e.credsFile), cf)
	assert.ErrorContains(t, err, "failed to load credentials")
}
