package akamai

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/mocks"
	"github.com/versent/saml2aws/v2/pkg/cfg"
	"github.com/versent/saml2aws/v2/pkg/creds"
	"github.com/versent/saml2aws/v2/pkg/prompter"
)

const (
	eaaHost = "eaa.example.test"
	duoHost = "api-0000.duo.example.test"

	landingPage = `<html><body><input id="xsrf" value="xsrf-1"/></body></html>`
	okJSON      = `{"status":"200"}`
	verifyNav   = `{"mfa":{"status":"verify"}}`
	doneNav     = `{"mfa":{"status":"done"}}`
	samlNav     = `{"navigate":{"body":"<form><input name=\"SAMLResponse\" value=\"YWthbWFpLWFzc2VydGlvbg==\"/></form>"}}`
	allOptions  = `{"mfa":{"config":{"options":["sms","email","totp","duo","unknown"]}}}`
)

type redirectTransport struct {
	target string
	fail   func(*http.Request) error
}

// RoundTrip sends every request, whatever its host or scheme, to the test
// server over plain HTTP, keeping the original Host header for routing.
func (rt *redirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.fail != nil {
		if err := rt.fail(req); err != nil {
			return nil, err
		}
	}
	r := req.Clone(req.Context())
	if r.Host == "" {
		r.Host = req.URL.Host
	}
	r.URL.Scheme = "http"
	r.URL.Host = rt.target
	res, err := http.DefaultTransport.RoundTrip(r)
	if res != nil {
		res.Request = req
	}
	return res, err
}

// fake is a scripted EAA/Duo service. Routes are keyed "METHOD host/path".
type fake struct {
	t      *testing.T
	mu     sync.Mutex
	routes map[string]http.HandlerFunc
	bodies map[string]string
	hdrs   map[string]http.Header
	navN   int
	nav    []string
}

func newFake(t *testing.T, nav ...string) *fake {
	f := &fake{t: t, routes: map[string]http.HandlerFunc{}, bodies: map[string]string{}, hdrs: map[string]http.Header{}, nav: nav}
	f.json("POST", eaaHost, "/api/v1/login", okJSON)
	f.routes["GET "+eaaHost+"/"] = func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, landingPage) }
	f.routes["POST "+eaaHost+"/api/v2/apps/navigate"] = func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		i := f.navN
		f.navN++
		f.mu.Unlock()
		if i >= len(f.nav) {
			i = len(f.nav) - 1
		}
		fmt.Fprint(w, f.nav[i])
	}
	return f
}

func (f *fake) json(method, host, path, body string) {
	f.routes[method+" "+host+path] = func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }
}

func (f *fake) body(key string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bodies[key]
}

func (f *fake) header(key, name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hdrs[key].Get(name)
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := r.Method + " " + r.Host + r.URL.Path
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.bodies[key] = string(b)
	f.hdrs[key] = r.Header.Clone()
	h := f.routes[key]
	f.mu.Unlock()
	if h == nil {
		http.NotFound(w, r)
		return
	}
	r.Body = io.NopCloser(strings.NewReader(string(b)))
	h(w, r)
}

func (f *fake) client(mfa string) (*Client, *redirectTransport) {
	f.t.Helper()
	srv := httptest.NewServer(f)
	f.t.Cleanup(srv.Close)
	c, err := New(&cfg.IDPAccount{MFA: mfa})
	require.NoError(f.t, err)
	rt := &redirectTransport{target: strings.TrimPrefix(srv.URL, "http://")}
	c.client.Transport = rt
	return c, rt
}

func details() *creds.LoginDetails {
	return &creds.LoginDetails{URL: "https://" + eaaHost + "/?app=saml.app.example", Username: "user@example.test", Password: "s3cret"}
}

func useMockPrompter(t *testing.T) *mocks.Prompter {
	t.Helper()
	orig := prompter.ActivePrompter
	m := &mocks.Prompter{}
	prompter.SetPrompter(m)
	t.Cleanup(func() {
		prompter.SetPrompter(orig)
		m.AssertExpectations(t)
	})
	return m
}

func settings(preferred, extra string) string {
	s := `{"mfa":{"settings":{"preferred":{"option":"` + preferred + `"}`
	if extra != "" {
		s += "," + extra
	}
	return s + `}}}`
}

func TestNew(t *testing.T) {
	c, err := New(&cfg.IDPAccount{MFA: "Auto", SkipVerify: true})
	require.NoError(t, err)
	assert.Equal(t, "Auto", c.mfa)
	require.NotNil(t, c.client.CheckResponseStatus)
}

func TestAuthenticateWithoutMFA(t *testing.T) {
	f := newFake(t, doneNav, samlNav)
	c, _ := f.client("Auto")

	got, err := c.Authenticate(details())
	require.NoError(t, err)
	assert.Equal(t, "YWthbWFpLWFzc2VydGlvbg==", got)

	var login AuthRequest
	require.NoError(t, json.Unmarshal([]byte(f.body("POST "+eaaHost+"/api/v1/login")), &login))
	assert.Equal(t, AuthRequest{Username: "user@example.test", Password: "s3cret"}, login)

	var nav NavRequest
	require.NoError(t, json.Unmarshal([]byte(f.body("POST "+eaaHost+"/api/v2/apps/navigate")), &nav))
	assert.Equal(t, "saml.app.example", nav.Hostname)
	assert.Equal(t, "xsrf-1", f.header("POST "+eaaHost+"/api/v1/login", "xsrf"))
	assert.Equal(t, "application/json", f.header("POST "+eaaHost+"/api/v1/login", "Content-Type"))
}

func TestAuthenticateInvalidURL(t *testing.T) {
	c, err := New(&cfg.IDPAccount{})
	require.NoError(t, err)

	_, err = c.Authenticate(&creds.LoginDetails{URL: "https://bad host/"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "error building akamaiURL")
}

func TestAuthenticateHTTPFailures(t *testing.T) {
	tests := []struct {
		name    string
		route   string
		wantErr string
	}{
		{"landing page", "GET " + eaaHost + "/", "error retrieving login request"},
		{"login", "POST " + eaaHost + "/api/v1/login", "error login to EAA IDP"},
		{"first navigate", "POST " + eaaHost + "/api/v2/apps/navigate", "error while navigation request to EAA"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake(t, doneNav, samlNav)
			f.routes[tt.route] = func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "boom", http.StatusInternalServerError)
			}
			c, _ := f.client("Auto")

			got, err := c.Authenticate(details())
			assert.Empty(t, got)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
			assert.Contains(t, err.Error(), "500")
		})
	}
}

func TestAuthenticateFinalNavigateFailure(t *testing.T) {
	f := newFake(t, doneNav)
	calls := 0
	f.routes["POST "+eaaHost+"/api/v2/apps/navigate"] = func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			fmt.Fprint(w, doneNav)
			return
		}
		http.Error(w, "boom", http.StatusBadGateway)
	}
	c, _ := f.client("Auto")

	_, err := c.Authenticate(details())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "error navigate request to EAA")
}

func TestAuthenticateTransportFailure(t *testing.T) {
	f := newFake(t, doneNav, samlNav)
	c, rt := f.client("Auto")
	rt.fail = func(*http.Request) error { return errors.New("network down") }

	_, err := c.Authenticate(details())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "network down")
}

func TestAuthenticateLogicalFailuresReturnError(t *testing.T) {
	tests := []struct {
		name  string
		setup func(f *fake)
	}{
		{"missing xsrf token", func(f *fake) {
			f.routes["GET "+eaaHost+"/"] = func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "<html></html>") }
		}},
		{"login rejected", func(f *fake) {
			f.json("POST", eaaHost, "/api/v1/login", `{"status":"401","msg":"bad credentials"}`)
		}},
		{"mfa not registered", func(f *fake) {
			f.nav = []string{`{"mfa":{"status":"register"}}`}
		}},
		{"no SAMLResponse in navigate body", func(f *fake) {
			f.nav = []string{doneNav, `{"navigate":{"body":"<html></html>"}}`}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake(t, doneNav, samlNav)
			tt.setup(f)
			c, _ := f.client("Auto")

			got, err := c.Authenticate(details())
			assert.Empty(t, got)
			require.Error(t, err)
		})
	}
}

func TestAuthenticateMFAOneTimeCodes(t *testing.T) {
	tests := []struct {
		name      string
		mfa       string
		settings  string
		pushPath  string
		verifyURL string
		category  string
		uuid      string
	}{
		{"sms preferred", "Auto", settings("sms", `"sms":[{"uuid":"u-sms"}]`),
			"/api/v1/mfa/user/phone/token/push", "/api/v1/mfa/user/phone/token/verify", "sms", "u-sms"},
		{"email preferred", "Auto", settings("email", `"email":[{"uuid":"u-mail"}]`),
			"/api/v1/mfa/user/email/token/push", "/api/v1/mfa/user/email/token/verify", "email", "u-mail"},
		{"totp preferred", "Auto", settings("totp", `"totp":[{"uuid":"u-totp"}]`),
			"", "/api/v1/mfa/user/totp/token/verify", "totp", "u-totp"},
		{"totp configured", "TOTP", settings("sms", `"totp":[{"uuid":"u-totp"}]`),
			"", "/api/v1/mfa/user/totp/token/verify", "totp", "u-totp"},
		{"sms configured", "sms", settings("totp", `"sms":[{"uuid":"u-sms"}]`),
			"/api/v1/mfa/user/phone/token/push", "/api/v1/mfa/user/phone/token/verify", "sms", "u-sms"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := useMockPrompter(t)
			m.On("StringRequired", "Enter MFA verification code").Return("246810").Once()

			f := newFake(t, verifyNav, samlNav)
			f.json("GET", eaaHost, "/api/v1/config/mfa", allOptions)
			f.json("GET", eaaHost, "/api/v1/mfa/token/settings", tt.settings)
			f.json("POST", eaaHost, "/api/v1/mfa/user/phone/token/push", okJSON)
			f.json("POST", eaaHost, "/api/v1/mfa/user/email/token/push", okJSON)
			for _, p := range []string{"phone", "email", "totp"} {
				f.json("POST", eaaHost, "/api/v1/mfa/user/"+p+"/token/verify", okJSON)
			}
			c, _ := f.client(tt.mfa)

			got, err := c.Authenticate(details())
			require.NoError(t, err)
			assert.Equal(t, "YWthbWFpLWFzc2VydGlvbg==", got)

			var verify MfaTokenVerify
			require.NoError(t, json.Unmarshal([]byte(f.body("POST "+eaaHost+tt.verifyURL)), &verify))
			assert.Equal(t, MfaTokenVerify{Category: tt.category, Token: "246810", Uuid: tt.uuid}, verify)

			pushed := f.body("POST "+eaaHost+"/api/v1/mfa/user/phone/token/push") != "" ||
				f.body("POST "+eaaHost+"/api/v1/mfa/user/email/token/push") != ""
			assert.Equal(t, tt.pushPath != "", pushed)
			if tt.pushPath != "" {
				var push MfaPushRequest
				require.NoError(t, json.Unmarshal([]byte(f.body("POST "+eaaHost+tt.pushPath)), &push))
				assert.Equal(t, MfaPushRequest{Force: false, Uuid: tt.uuid}, push)
			}
		})
	}
}

func TestAuthenticateMFAChoosesFromPrompt(t *testing.T) {
	m := useMockPrompter(t)
	m.On("Choose", "Select which MFA option to use", []string{"SMS MFA authentication", "EMAIL MFA authentication", "TOTP MFA authentication", "DUO MFA authentication"}).Return(2).Once()
	m.On("StringRequired", "Enter MFA verification code").Return("112233").Once()

	f := newFake(t, verifyNav, samlNav)
	f.json("GET", eaaHost, "/api/v1/config/mfa", allOptions)
	f.json("GET", eaaHost, "/api/v1/mfa/token/settings", settings("sms", `"totp":[{"uuid":"u-totp"}]`))
	f.json("POST", eaaHost, "/api/v1/mfa/user/totp/token/verify", okJSON)
	// "other" is not one of the supported providers, so the user is asked to pick
	c, _ := f.client("other")

	got, err := c.Authenticate(details())
	require.NoError(t, err)
	assert.Equal(t, "YWthbWFpLWFzc2VydGlvbg==", got)
}

func TestAuthenticateMFAUnsupported(t *testing.T) {
	tests := []struct {
		name     string
		mfa      string
		options  string
		settings string
	}{
		{"preferred option not supported", "Auto", allOptions, settings("unknown", "")},
		{"no supported options at all", "totp", `{"mfa":{"config":{"options":["unknown"]}}}`, settings("totp", "")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake(t, verifyNav, samlNav)
			f.json("GET", eaaHost, "/api/v1/config/mfa", tt.options)
			f.json("GET", eaaHost, "/api/v1/mfa/token/settings", tt.settings)
			c, _ := f.client(tt.mfa)

			got, err := c.Authenticate(details())
			assert.Empty(t, got)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "unsupported mfa provider")
		})
	}
}

func TestAuthenticateMFAConfigHTTPFailures(t *testing.T) {
	for _, route := range []string{
		"GET " + eaaHost + "/api/v1/config/mfa",
		"GET " + eaaHost + "/api/v1/mfa/token/settings",
	} {
		t.Run(route, func(t *testing.T) {
			f := newFake(t, verifyNav, samlNav)
			f.json("GET", eaaHost, "/api/v1/config/mfa", allOptions)
			f.json("GET", eaaHost, "/api/v1/mfa/token/settings", settings("totp", ""))
			f.routes[route] = func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", 503) }
			c, _ := f.client("Auto")

			_, err := c.Authenticate(details())
			require.Error(t, err)
			assert.Contains(t, err.Error(), "error verifying MFA")
		})
	}
}

func TestAuthenticateMFAOneTimeCodeRequestFailures(t *testing.T) {
	for _, route := range []string{
		"POST " + eaaHost + "/api/v1/mfa/user/phone/token/push",
		"POST " + eaaHost + "/api/v1/mfa/user/phone/token/verify",
	} {
		t.Run(route, func(t *testing.T) {
			m := useMockPrompter(t)
			m.On("StringRequired", "Enter MFA verification code").Return("1").Maybe()

			f := newFake(t, verifyNav, samlNav)
			f.json("GET", eaaHost, "/api/v1/config/mfa", allOptions)
			f.json("GET", eaaHost, "/api/v1/mfa/token/settings", settings("sms", `"sms":[{"uuid":"u"}]`))
			f.json("POST", eaaHost, "/api/v1/mfa/user/phone/token/push", okJSON)
			f.json("POST", eaaHost, "/api/v1/mfa/user/phone/token/verify", okJSON)
			f.routes[route] = func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", 500) }
			c, _ := f.client("Auto")

			_, err := c.Authenticate(details())
			require.Error(t, err)
			assert.Contains(t, err.Error(), "error verifying MFA")
		})
	}
}

func duoFake(t *testing.T, factor, passcode *string, statusBodies ...string) *fake {
	t.Helper()
	f := newFake(t, verifyNav, samlNav)
	f.json("GET", eaaHost, "/api/v1/config/mfa", allOptions)
	f.json("GET", eaaHost, "/api/v1/mfa/token/settings",
		settings("duo", `"duo":[{"duo_host":"`+duoHost+`","token":"TX|aaa:APP|bbb"}]`))
	f.json("POST", eaaHost, "/api/v1/mfa/user/duo/token/verify", okJSON)
	f.routes["POST "+duoHost+"/frame/web/v1/auth"] = func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "TX|aaa", r.URL.Query().Get("tx"))
		fmt.Fprint(w, `<input name="sid" value="sid&#43;2"/>`)
	}
	f.routes["POST "+duoHost+"/frame/prompt"] = func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		assert.Equal(t, "sid+2", r.PostForm.Get("sid"))
		*factor = r.PostForm.Get("factor")
		*passcode = r.PostForm.Get("passcode")
		fmt.Fprint(w, `{"stat":"OK","response":{"txid":"tx-7"}}`)
	}
	n := 0
	f.routes["POST "+duoHost+"/frame/status"] = func(w http.ResponseWriter, r *http.Request) {
		i := n
		n++
		if i >= len(statusBodies) {
			i = len(statusBodies) - 1
		}
		fmt.Fprint(w, statusBodies[i])
	}
	f.json("POST", duoHost, "/frame/status/result", `{"response":{"cookie":"duo-cookie"}}`)
	return f
}

const duoSuccess = `{"response":{"result":"SUCCESS","status":"ok","result_url":"/frame/status/result"}}`

func TestAuthenticateMFADuo(t *testing.T) {
	tests := []struct {
		name       string
		option     string
		chosen     int
		prompted   bool
		wantFactor string
		wantCode   string
	}{
		{"push", "Duo Push", 0, false, "Duo Push", ""},
		{"passcode", "Passcode", 1, false, "Passcode", "778899"},
		{"asks the user", "", 0, true, "Duo Push", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := useMockPrompter(t)
			if tt.prompted {
				m.On("Choose", "Select a DUO MFA Option", []string{"Duo Push", "Passcode"}).Return(tt.chosen).Once()
			}
			if tt.wantCode != "" {
				m.On("StringRequired", "Enter passcode").Return(tt.wantCode).Once()
			}

			var factor, passcode string
			f := duoFake(t, &factor, &passcode, duoSuccess)
			c, _ := f.client("Auto")
			ld := details()
			ld.DuoMFAOption = tt.option

			got, err := c.Authenticate(ld)
			require.NoError(t, err)
			assert.Equal(t, "YWthbWFpLWFzc2VydGlvbg==", got)
			assert.Equal(t, tt.wantFactor, factor)
			assert.Equal(t, tt.wantCode, passcode)

			var verify MfaTokenVerify
			require.NoError(t, json.Unmarshal([]byte(f.body("POST "+eaaHost+"/api/v1/mfa/user/duo/token/verify")), &verify))
			assert.Equal(t, MfaTokenVerify{
				Category: "duo", Uuid: "duo",
				DuoSigRequest: "TX|aaa:APP|bbb", DuoSigResponse: "duo-cookie:APP|bbb",
			}, verify)
		})
	}
}

func TestAuthenticateMFADuoPollsPendingPush(t *testing.T) {
	if testing.Short() {
		t.Skip("polls with a 3s delay")
	}
	var factor, passcode string
	f := duoFake(t, &factor, &passcode, `{"response":{"result":"PENDING","status":"waiting"}}`, duoSuccess)
	c, _ := f.client("Auto")
	ld := details()
	ld.DuoMFAOption = "Duo Push"

	got, err := c.Authenticate(ld)
	require.NoError(t, err)
	assert.Equal(t, "YWthbWFpLWFzc2VydGlvbg==", got)
}

func TestAuthenticateMFADuoHTTPFailures(t *testing.T) {
	for _, route := range []string{
		"POST " + duoHost + "/frame/web/v1/auth",
		"POST " + duoHost + "/frame/prompt",
		"POST " + duoHost + "/frame/status",
		"POST " + duoHost + "/frame/status/result",
		"POST " + eaaHost + "/api/v1/mfa/user/duo/token/verify",
	} {
		t.Run(route, func(t *testing.T) {
			var factor, passcode string
			f := duoFake(t, &factor, &passcode, duoSuccess)
			f.routes[route] = func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", 500) }
			c, _ := f.client("Auto")
			ld := details()
			ld.DuoMFAOption = "Duo Push"

			got, err := c.Authenticate(ld)
			assert.Empty(t, got)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "error verifying MFA")
		})
	}
}

func TestAuthenticateMFADuoMissingSID(t *testing.T) {
	var factor, passcode string
	f := duoFake(t, &factor, &passcode, duoSuccess)
	f.routes["POST "+duoHost+"/frame/web/v1/auth"] = func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html></html>")
	}
	c, _ := f.client("Auto")

	got, err := c.Authenticate(details())
	assert.Empty(t, got)
	require.Error(t, err)
	assert.Empty(t, factor, "must not continue to the Duo prompt without a sid")
}

func TestAuthenticateMFASingleNonMatchingOptionUsesIndexZero(t *testing.T) {
	m := useMockPrompter(t)
	m.On("StringRequired", "Enter MFA verification code").Return("123456").Once()

	f := newFake(t, verifyNav, samlNav)
	f.json("GET", eaaHost, "/api/v1/config/mfa", `{"mfa":{"config":{"options":["totp"]}}}`)
	f.json("GET", eaaHost, "/api/v1/mfa/token/settings", settings("totp", `"totp":[{"uuid":"u-totp"}]`))
	f.json("POST", eaaHost, "/api/v1/mfa/user/totp/token/verify", okJSON)
	c, _ := f.client("SMS")

	got, err := c.Authenticate(details())
	require.NoError(t, err)
	assert.Equal(t, "YWthbWFpLWFzc2VydGlvbg==", got)
}

func TestAuthenticateMFAVerifyFailureReturnsError(t *testing.T) {
	m := useMockPrompter(t)
	m.On("StringRequired", "Enter MFA verification code").Return("000000").Once()

	f := newFake(t, verifyNav, samlNav)
	f.json("GET", eaaHost, "/api/v1/config/mfa", `{"mfa":{"config":{"options":["totp"]}}}`)
	f.json("GET", eaaHost, "/api/v1/mfa/token/settings", settings("totp", `"totp":[{"uuid":"u-totp"}]`))
	f.json("POST", eaaHost, "/api/v1/mfa/user/totp/token/verify", `{"status":"400"}`)
	c, _ := f.client("Auto")

	got, err := c.Authenticate(details())
	assert.Empty(t, got)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Unable to verify mfa token")
}

func TestSupportedMfaOptions(t *testing.T) {
	for _, id := range []string{IdentifierDuoMfa, IdentifierSmsMfa, IdentifierEmailMfa, IdentifierTotpMfa} {
		opt, ok := supportedMfaOptions[id]
		require.True(t, ok, id)
		assert.Equal(t, id, opt.UserMfaOption)
		assert.NotEmpty(t, opt.UserDisplayString)
	}
}
