package okta

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PuerkitoBio/goquery"
	u2fhost "github.com/marshallbrekka/go-u2fhost"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/mocks"
	"github.com/versent/saml2aws/v2/pkg/creds"
	"github.com/versent/saml2aws/v2/pkg/prompter"
)

var (
	mockAnyOptions = mock.Anything
	mockAnyAuthReq = mock.Anything
)

func newDoc(res *http.Response) (*goquery.Document, error) {
	return goquery.NewDocumentFromReader(res.Body)
}

func docFromString(s string) (*goquery.Document, error) {
	return goquery.NewDocumentFromReader(strings.NewReader(s))
}

const flowSAML = "PHNhbWw+Zmxvdzwvc2FtbD4=" // base64 of a tiny synthetic document

// useMockPrompter installs a mock prompter and restores the previous one.
func useMockPrompter(t *testing.T) *mocks.Prompter {
	t.Helper()
	old := prompter.ActivePrompter
	pr := &mocks.Prompter{}
	prompter.SetPrompter(pr)
	t.Cleanup(func() { prompter.SetPrompter(old) })
	return pr
}

// flowServer builds a TLS server from a path -> handler map.
func flowServer(t *testing.T, routes map[string]http.HandlerFunc) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	for p, h := range routes {
		mux.HandleFunc(p, h)
	}
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

func writeJSON(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}
}

func samlForm(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><body><form action="%s" method="post"><input name="SAMLResponse" value="%s"/></form></body></html>`, action, flowSAML)
	}
}

// factorsResp builds an MFA_REQUIRED body with the given provider/type/id factors.
func factorsResp(base string, factors ...[3]string) string {
	var parts []string
	for _, f := range factors {
		parts = append(parts, fmt.Sprintf(`{"id":%q,"provider":%q,"factorType":%q,"_links":{"verify":{"href":"%s/verify"}}}`, f[2], f[0], f[1], base))
	}
	return fmt.Sprintf(`{"stateToken":"ST","status":"MFA_REQUIRED","_embedded":{"factors":[%s]}}`, strings.Join(parts, ","))
}

func TestAuthenticate_DisabledSessions(t *testing.T) {
	useMemHelper(t)
	var gotToken atomic.Value
	var ts *httptest.Server
	ts = flowServer(t, map[string]http.HandlerFunc{
		"/api/v1/authn": writeJSON(`{"status":"SUCCESS","sessionToken":"tok1"}`),
		"/login/sessionCookieRedirect": func(w http.ResponseWriter, r *http.Request) {
			gotToken.Store(r.URL.Query().Get("token"))
			samlForm(ts.URL)(w, r)
		},
	})
	oc, ld := setupTestClient(t, ts, "AUTO")
	oc.disableSessions = true

	saml, err := oc.Authenticate(ld)
	require.NoError(t, err)
	assert.Equal(t, flowSAML, saml)
	assert.Equal(t, "tok1", gotToken.Load())
}

func TestAuthenticate_Sessions(t *testing.T) {
	h := useMemHelper(t)
	var ts *httptest.Server
	ts = flowServer(t, map[string]http.HandlerFunc{
		"/api/v1/authn":       writeJSON(`{"status":"SUCCESS","sessionToken":"tok1"}`),
		"/api/v1/sessions":    writeJSON(`{"id":"sid1","status":"ACTIVE","sessionToken":"tok2","expiresAt":"later"}`),
		"/api/v1/sessions/me": writeJSON(`{"status":"ACTIVE"}`),
		"/":                   func(w http.ResponseWriter, r *http.Request) { samlForm(ts.URL)(w, r) },
	})
	oc, ld := setupTestClient(t, ts, "AUTO")

	saml, err := oc.Authenticate(ld)
	require.NoError(t, err)
	assert.Equal(t, flowSAML, saml)
	assert.Equal(t, "sid1", ld.OktaSessionCookie)
	assert.Equal(t, "sid1", h.store[ts.URL+"/sessionCookie"].Secret)
}

func TestAuthenticate_ExistingSession(t *testing.T) {
	useMemHelper(t)
	var ts *httptest.Server
	ts = flowServer(t, map[string]http.HandlerFunc{
		"/api/v1/sessions/me": writeJSON(`{"status":"ACTIVE"}`),
		"/":                   func(w http.ResponseWriter, r *http.Request) { samlForm(ts.URL)(w, r) },
	})
	oc, ld := setupTestClient(t, ts, "AUTO")
	ld.OktaSessionCookie = "sid-existing"

	saml, err := oc.Authenticate(ld)
	require.NoError(t, err)
	assert.Equal(t, flowSAML, saml)
}

func TestAuthenticate_InvalidSessionFallsBack(t *testing.T) {
	useMemHelper(t)
	var ts *httptest.Server
	var meCalls int32
	ts = flowServer(t, map[string]http.HandlerFunc{
		"/api/v1/authn":    writeJSON(`{"status":"SUCCESS","sessionToken":"tok1"}`),
		"/api/v1/sessions": writeJSON(`{"id":"sid-new","status":"ACTIVE"}`),
		"/api/v1/sessions/me": func(w http.ResponseWriter, r *http.Request) {
			if atomic.AddInt32(&meCalls, 1) == 1 {
				http.Error(w, "gone", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"status":"ACTIVE"}`))
		},
		"/": func(w http.ResponseWriter, r *http.Request) { samlForm(ts.URL)(w, r) },
	})
	oc, ld := setupTestClient(t, ts, "AUTO")
	ld.OktaSessionCookie = "stale"

	saml, err := oc.Authenticate(ld)
	require.NoError(t, err)
	assert.Equal(t, flowSAML, saml)
	assert.Equal(t, "sid-new", ld.OktaSessionCookie)
}

func TestAuthenticate_StepUp(t *testing.T) {
	useMemHelper(t)
	var ts *httptest.Server
	var appCalls, authnCalls int32
	ts = flowServer(t, map[string]http.HandlerFunc{
		"/api/v1/sessions/me": writeJSON(`{"status":"ACTIVE"}`),
		"/api/v1/authn": func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&authnCalls, 1)
			_, _ = w.Write([]byte(`{"status":"SUCCESS","sessionToken":"tok1"}`))
		},
		"/": func(w http.ResponseWriter, r *http.Request) {
			if atomic.AddInt32(&appCalls, 1) == 1 {
				_, _ = w.Write([]byte(`<html><a href="/login/step-up/x"></a><script>var stateToken = 'STEP';</script></html>`))
				return
			}
			samlForm(ts.URL)(w, r)
		},
	})
	oc, ld := setupTestClient(t, ts, "AUTO")
	ld.OktaSessionCookie = "sid"

	saml, err := oc.Authenticate(ld)
	require.NoError(t, err)
	assert.Equal(t, flowSAML, saml)
	assert.Equal(t, "STEP", ld.StateToken)
	assert.EqualValues(t, 1, atomic.LoadInt32(&authnCalls))
}

func TestAuthenticate_StepUpWithoutToken(t *testing.T) {
	useMemHelper(t)
	ts := flowServer(t, map[string]http.HandlerFunc{
		"/api/v1/sessions/me": writeJSON(`{"status":"ACTIVE"}`),
		"/": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`<html>/login/step-up/ nothing else</html>`))
		},
	})
	oc, ld := setupTestClient(t, ts, "AUTO")
	ld.OktaSessionCookie = "sid"

	_, err := oc.Authenticate(ld)
	assert.ErrorContains(t, err, "error retrieving saml response")
}

func TestAuthenticate_LockedOut(t *testing.T) {
	useMemHelper(t)
	ts := flowServer(t, map[string]http.HandlerFunc{
		"/api/v1/authn": writeJSON(`{"status":"LOCKED_OUT"}`),
	})
	oc, ld := setupTestClient(t, ts, "AUTO")

	_, err := oc.Authenticate(ld)
	assert.EqualError(t, err, "the account is locked")
}

func TestAuthenticate_BadURL(t *testing.T) {
	useMemHelper(t)
	ts := flowServer(t, nil)
	oc, ld := setupTestClient(t, ts, "AUTO")
	ld.URL = "http://[::1"

	_, err := oc.Authenticate(ld)
	assert.Error(t, err)
	_, _, _, err = oc.primaryAuth(ld)
	assert.Error(t, err)
}

func TestAuthenticate_MFATotp(t *testing.T) {
	useMemHelper(t)
	var ts *httptest.Server
	var passcode atomic.Value
	ts = flowServer(t, map[string]http.HandlerFunc{
		"/api/v1/authn": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(factorsResp(ts.URL, [3]string{"GOOGLE", "token:software:totp", "f1"})))
		},
		"/verify": func(w http.ResponseWriter, r *http.Request) {
			b := make([]byte, 512)
			n, _ := r.Body.Read(b)
			if strings.Contains(string(b[:n]), "passCode") {
				passcode.Store(string(b[:n]))
			}
			_, _ = w.Write([]byte(`{"status":"SUCCESS","sessionToken":"tok-mfa"}`))
		},
		"/api/v1/sessions":    writeJSON(`{"id":"sid","status":"ACTIVE"}`),
		"/api/v1/sessions/me": writeJSON(`{"status":"ACTIVE"}`),
		"/":                   func(w http.ResponseWriter, r *http.Request) { samlForm(ts.URL)(w, r) },
	})
	oc, ld := setupTestClient(t, ts, "AUTO")
	ld.MFAToken = "123456"

	saml, err := oc.Authenticate(ld)
	require.NoError(t, err)
	assert.Equal(t, flowSAML, saml)
	assert.Contains(t, passcode.Load(), "123456")
}

func TestCreateSession_Errors(t *testing.T) {
	useMemHelper(t)
	var status atomic.Value
	status.Store(http.StatusOK)
	ts := flowServer(t, map[string]http.HandlerFunc{
		"/api/v1/sessions": func(w http.ResponseWriter, r *http.Request) {
			if c := status.Load().(int); c != http.StatusOK {
				w.WriteHeader(c)
				return
			}
			_, _ = w.Write([]byte(`{"id":"sid","status":"MFA_ENROLL"}`))
		},
	})
	oc, ld := setupTestClient(t, ts, "AUTO")

	_, _, err := oc.createSession(nil, "tok")
	assert.ErrorContains(t, err, "nil input")
	_, _, err = oc.createSession(ld, "")
	assert.ErrorContains(t, err, "nil input")

	bad := *ld
	bad.URL = "http://[::1"
	_, _, err = oc.createSession(&bad, "tok")
	assert.ErrorContains(t, err, "error building okta url")

	_, _, err = oc.createSession(ld, "tok")
	assert.EqualError(t, err, "MFA_ENROLL")

	// non-2xx responses are rejected by the client's response validator
	status.Store(http.StatusUnauthorized)
	_, _, err = oc.createSession(ld, "tok")
	assert.Error(t, err)
	status.Store(http.StatusInternalServerError)
	_, _, err = oc.createSession(ld, "tok")
	assert.Error(t, err)
}

func TestCreateSession_MFARequired(t *testing.T) {
	useMemHelper(t)
	var ts *httptest.Server
	ts = flowServer(t, map[string]http.HandlerFunc{
		"/api/v1/sessions": func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, `{"id":"sid","status":"MFA_REQUIRED","stateToken":"ST","_embedded":{"factors":[{"id":"f1","provider":"OKTA","factorType":"token:software:totp","_links":{"verify":{"href":"%s/verify"}}}]}}`, ts.URL)
		},
		"/verify": writeJSON(`{"sessionToken":"tok-v","status":"SUCCESS"}`),
	})
	oc, ld := setupTestClient(t, ts, "AUTO")
	ld.MFAToken = "000111"

	cookie, tok, err := oc.createSession(ld, "tok")
	require.NoError(t, err)
	assert.Equal(t, "sid", cookie)
	assert.Equal(t, "tok-v", tok)
}

func TestCreateSession_StoreFailure(t *testing.T) {
	h := useMemHelper(t)
	h.addErr = fmt.Errorf("store down")
	ts := flowServer(t, map[string]http.HandlerFunc{
		"/api/v1/sessions": writeJSON(`{"id":"sid","status":"ACTIVE"}`),
	})
	oc, ld := setupTestClient(t, ts, "AUTO")

	_, _, err := oc.createSession(ld, "tok")
	assert.ErrorContains(t, err, "error storing okta session token")
}

func TestValidateSession(t *testing.T) {
	useMemHelper(t)
	var body atomic.Value
	body.Store(`{"status":"ACTIVE"}`)
	var ts *httptest.Server
	ts = flowServer(t, map[string]http.HandlerFunc{
		"/api/v1/sessions/me": func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "sid=abc", r.Header.Get("Cookie"))
			s := body.Load().(string)
			s = strings.ReplaceAll(s, "BASE", ts.URL)
			_, _ = w.Write([]byte(s))
		},
		"/verify": writeJSON(`{"sessionToken":"t","status":"SUCCESS"}`),
	})
	oc, ld := setupTestClient(t, ts, "AUTO")
	ld.OktaSessionCookie = "abc"
	ld.MFAToken = "111222"

	assert.ErrorContains(t, oc.validateSession(nil), "nil input")

	bad := *ld
	bad.URL = "http://[::1"
	assert.Error(t, oc.validateSession(&bad))

	assert.NoError(t, oc.validateSession(ld))

	body.Store(`{"status":"MFA_ENROLL"}`)
	assert.EqualError(t, oc.validateSession(ld), "MFA_ENROLL")

	body.Store(`{"status":"MFA_REQUIRED","stateToken":"ST","_embedded":{"factors":[{"id":"f","provider":"OKTA","factorType":"token:software:totp","_links":{"verify":{"href":"BASE/verify"}}}]}}`)
	assert.NoError(t, oc.validateSession(ld))

	body.Store(`{"status":"MFA_REQUIRED","stateToken":"ST","_embedded":{"factors":[{"id":"f","provider":"NOPE","factorType":"x","_links":{"verify":{"href":"BASE/verify"}}}]}}`)
	assert.ErrorContains(t, oc.validateSession(ld), "error verifying MFA")
}

func TestFollow_RedirectChain(t *testing.T) {
	useMemHelper(t)
	var ts *httptest.Server
	ts = flowServer(t, map[string]http.HandlerFunc{
		"/start": func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `<form action="%s/second" method="post"><input name="SAMLRequest" value="req"/></form>`, ts.URL)
		},
		"/second": func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "req", r.FormValue("SAMLRequest"))
			fmt.Fprintf(w, `<form action="%s/third" method="post"><input name="RelayState" value="rs"/></form>`, ts.URL)
		},
		"/third": func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `<form action="%s/fourth" method="post"><input name="SAMLResponse" value="%s"/><input name="other" value="x"/></form>`, ts.URL, flowSAML)
		},
		"/fourth": func(w http.ResponseWriter, r *http.Request) {
			samlForm(ts.URL)(w, r)
		},
	})
	oc, ld := setupTestClient(t, ts, "AUTO")
	req, err := http.NewRequest("GET", ts.URL+"/start", nil)
	require.NoError(t, err)

	saml, err := oc.follow(t.Context(), req, ld)
	require.NoError(t, err)
	assert.Equal(t, flowSAML, saml)
}

func TestFollow_BadSAMLBase64(t *testing.T) {
	useMemHelper(t)
	var ts *httptest.Server
	ts = flowServer(t, map[string]http.HandlerFunc{
		"/": func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `<form action="%s"><input name="SAMLResponse" value="!!notbase64"/></form>`, ts.URL)
		},
	})
	oc, ld := setupTestClient(t, ts, "AUTO")
	req, _ := http.NewRequest("GET", ts.URL, nil)

	_, err := oc.follow(t.Context(), req, ld)
	assert.ErrorContains(t, err, "failed to decode saml-response")
}

func TestFollow_UnknownDocumentNoStateToken(t *testing.T) {
	useMemHelper(t)
	ts := flowServer(t, map[string]http.HandlerFunc{
		"/": func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`<html><p>hi</p></html>`)) },
	})
	oc, ld := setupTestClient(t, ts, "AUTO")
	req, _ := http.NewRequest("GET", ts.URL, nil)

	_, err := oc.follow(t.Context(), req, ld)
	assert.ErrorContains(t, err, "failed to getStateToken")
}

func TestFollow_UnknownDocumentWithStateToken(t *testing.T) {
	useMemHelper(t)
	var ts *httptest.Server
	var calls int32
	ts = flowServer(t, map[string]http.HandlerFunc{
		"/api/v1/authn":       writeJSON(`{"status":"SUCCESS","sessionToken":"tok1"}`),
		"/api/v1/sessions":    writeJSON(`{"id":"sid","status":"ACTIVE"}`),
		"/api/v1/sessions/me": writeJSON(`{"status":"ACTIVE"}`),
		"/": func(w http.ResponseWriter, r *http.Request) {
			if atomic.AddInt32(&calls, 1) <= 2 {
				_, _ = w.Write([]byte(`<html><script>var stateToken = 'A\x2DB';</script></html>`))
				return
			}
			samlForm(ts.URL)(w, r)
		},
	})
	oc, ld := setupTestClient(t, ts, "AUTO")
	req, _ := http.NewRequest("GET", ts.URL, nil)

	saml, err := oc.follow(t.Context(), req, ld)
	require.NoError(t, err)
	assert.Equal(t, flowSAML, saml)
	assert.Equal(t, "A-B", ld.StateToken)
}

func TestFollow_RequestError(t *testing.T) {
	ts := flowServer(t, nil)
	oc, ld := setupTestClient(t, ts, "AUTO")
	req, _ := http.NewRequest("GET", "http://127.0.0.1:1/", nil)

	_, err := oc.follow(t.Context(), req, ld)
	assert.ErrorContains(t, err, "error following")
}

func TestExtractSAMLResponse(t *testing.T) {
	ts := flowServer(t, map[string]http.HandlerFunc{
		"/": samlForm("x"),
	})
	oc, _ := setupTestClient(t, ts, "AUTO")
	res, err := oc.client.Get(ts.URL)
	require.NoError(t, err)
	defer res.Body.Close()
	doc, err := newDoc(res)
	require.NoError(t, err)

	v, ok := extractSAMLResponse(doc)
	assert.True(t, ok)
	dec, _ := base64.StdEncoding.DecodeString(v)
	assert.Equal(t, "<saml>flow</saml>", string(dec))
	assert.True(t, docIsFormSamlResponse(doc))
	assert.False(t, docIsFormSamlRequest(doc))
	assert.False(t, docIsFormResume(doc))
	assert.False(t, docIsFormRedirectToTarget(doc, ""))
	assert.True(t, docIsFormRedirectToTarget(doc, "x"))
}

func TestDocIsFormRedirectToTarget_DefaultAWS(t *testing.T) {
	for _, action := range []string{
		"https://signin.aws.amazon.com/saml",
		"https://signin.amazonaws-us-gov.com/saml",
		"https://signin.amazonaws.cn/saml",
	} {
		doc, err := docFromString(fmt.Sprintf(`<form action="%s"></form>`, action))
		require.NoError(t, err)
		assert.True(t, docIsFormRedirectToTarget(doc, ""), action)
	}
}

func TestFindMfaOption(t *testing.T) {
	opts := []string{"SMS MFA authentication - a", "TOTP MFA authentication - b", "TOTP MFA authentication - c"}
	assert.Equal(t, 1, findMfaOption("TOTP", opts, 0))
	assert.Equal(t, 2, findMfaOption("TOTP", opts, 2))
	assert.Equal(t, 0, findMfaOption("NOPE", opts, 0))
}

func TestGetDeviceTokenFromOkta(t *testing.T) {
	var withCookie atomic.Bool
	withCookie.Store(true)
	ts := flowServer(t, map[string]http.HandlerFunc{
		"/": func(w http.ResponseWriter, r *http.Request) {
			if withCookie.Load() {
				http.SetCookie(w, &http.Cookie{Name: "DT", Value: "dt-123"})
			}
		},
	})
	oc, ld := setupTestClient(t, ts, "AUTO")

	dt, err := oc.getDeviceTokenFromOkta(ld)
	require.NoError(t, err)
	assert.Equal(t, "dt-123", dt)

	withCookie.Store(false)
	_, err = oc.getDeviceTokenFromOkta(ld)
	assert.ErrorContains(t, err, "unable to get a device token")

	ld.URL = "http://[::1"
	_, err = oc.getDeviceTokenFromOkta(ld)
	assert.Error(t, err)
}

func TestVerifyMfa_TotpPrompts(t *testing.T) {
	var ts *httptest.Server
	var body atomic.Value
	ts = flowServer(t, map[string]http.HandlerFunc{
		"/verify": func(w http.ResponseWriter, r *http.Request) {
			b := make([]byte, 512)
			n, _ := r.Body.Read(b)
			body.Store(string(b[:n]))
			_, _ = w.Write([]byte(`{"status":"SUCCESS","sessionToken":"tok-totp"}`))
		},
	})
	for _, f := range [][3]string{
		{"OKTA", "token:software:totp", "f1"},
		{"GOOGLE", "token:software:totp", "f1"},
		{"SYMANTEC", "token", "f1"},
		{"OKTA", "sms", "f1"},
		{"OKTA", "email", "f1"},
	} {
		t.Run(f[0]+" "+f[1], func(t *testing.T) {
			pr := useMockPrompter(t)
			pr.On("RequestSecurityCode", "000000").Return("654321")
			oc, _ := setupTestClient(t, ts, "AUTO")

			tok, err := verifyMfa(oc, "", &creds.LoginDetails{}, factorsResp(ts.URL, f))
			require.NoError(t, err)
			assert.Equal(t, "tok-totp", tok)
			assert.Contains(t, body.Load(), "654321")
			pr.AssertExpectations(t)
		})
	}
}

func TestVerifyMfa_Yubikey(t *testing.T) {
	ts := flowServer(t, map[string]http.HandlerFunc{
		"/verify": writeJSON(`{"status":"SUCCESS","sessionToken":"tok-yubi"}`),
	})
	pr := useMockPrompter(t)
	pr.On("Password", "Press the button on your yubikey").Return("ccccccotp")
	oc, _ := setupTestClient(t, ts, "AUTO")

	tok, err := verifyMfa(oc, "", &creds.LoginDetails{}, factorsResp(ts.URL, [3]string{"YUBICO", "token:hardware", "f1"}))
	require.NoError(t, err)
	assert.Equal(t, "tok-yubi", tok)
	pr.AssertExpectations(t)
}

func TestVerifyMfa_TotpTokenRejected(t *testing.T) {
	ts := flowServer(t, map[string]http.HandlerFunc{
		"/verify": writeJSON(`{"status":"MFA_CHALLENGE"}`),
	})
	oc, _ := setupTestClient(t, ts, "AUTO")

	_, err := verifyMfa(oc, "", &creds.LoginDetails{MFAToken: "1"}, factorsResp(ts.URL, [3]string{"OKTA", "token:software:totp", "f1"}))
	assert.ErrorContains(t, err, "MFA_CHALLENGE")
}

func TestExtractSessionToken_Errors(t *testing.T) {
	_, err := extractSessionToken(strings.NewReader(`{"status":"FAILED"}`))
	assert.ErrorContains(t, err, `"FAILED"`)
	_, err = extractSessionToken(strings.NewReader(`{}`))
	assert.ErrorContains(t, err, "does not contain session token")
}

func TestVerifyMfa_UnsupportedProvider(t *testing.T) {
	ts := flowServer(t, nil)
	oc, _ := setupTestClient(t, ts, "AUTO")

	_, err := verifyMfa(oc, "", &creds.LoginDetails{}, factorsResp(ts.URL, [3]string{"ACME", "magic", "f1"}))
	assert.EqualError(t, err, "unsupported mfa provider")
}

func TestVerifyMfa_ChooseAmongOptions(t *testing.T) {
	var ts *httptest.Server
	var verified atomic.Value
	ts = flowServer(t, map[string]http.HandlerFunc{
		"/verify": func(w http.ResponseWriter, r *http.Request) {
			verified.Store(true)
			_, _ = w.Write([]byte(`{"status":"SUCCESS","sessionToken":"tok-sel"}`))
		},
	})
	resp := factorsResp(ts.URL,
		[3]string{"OKTA", "sms", "f1"},
		[3]string{"OKTA", "push", "f2"},
		[3]string{"GOOGLE", "token:software:totp", "f3"})

	t.Run("AUTO prompts", func(t *testing.T) {
		pr := useMockPrompter(t)
		pr.On("Choose", "Select which MFA option to use", mockAnyOptions).Return(1)
		oc, _ := setupTestClient(t, ts, "AUTO")

		tok, err := verifyMfa(oc, "", &creds.LoginDetails{}, resp)
		require.NoError(t, err)
		assert.Equal(t, "tok-sel", tok)
	})

	t.Run("named factor", func(t *testing.T) {
		pr := useMockPrompter(t)
		oc, _ := setupTestClient(t, ts, "TOTP")

		tok, err := verifyMfa(oc, "", &creds.LoginDetails{MFAToken: "1"}, resp)
		require.NoError(t, err)
		assert.Equal(t, "tok-sel", tok)
		pr.AssertNotCalled(t, "Choose")
	})

	t.Run("duplicate factor types prompt", func(t *testing.T) {
		pr := useMockPrompter(t)
		pr.On("Choose", "Multiple SMS MFA options found. Select which MFA option to use", mockAnyOptions).Return(1)
		oc, _ := setupTestClient(t, ts, "SMS")
		two := factorsResp(ts.URL, [3]string{"OKTA", "sms", "a"}, [3]string{"OKTA", "sms", "b"})

		tok, err := verifyMfa(oc, "", &creds.LoginDetails{MFAToken: "1"}, two)
		require.NoError(t, err)
		assert.Equal(t, "tok-sel", tok)
		pr.AssertExpectations(t)
	})
}

func TestVerifyMfa_PushOutcomes(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		token   string
		wantErr string
	}{
		{"approved", `{"status":"SUCCESS","sessionToken":"tok-push","expiresAt":"x"}`, "tok-push", ""},
		{"timeout", `{"status":"MFA_CHALLENGE","factorResult":"TIMEOUT"}`, "", "did not accept MFA in time"},
		{"rejected", `{"status":"MFA_CHALLENGE","factorResult":"REJECTED"}`, "", "rejected by user"},
		{"unknown", `{"status":"MFA_CHALLENGE","factorResult":"WEIRD"}`, "", "Unsupported response from Okta"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := flowServer(t, map[string]http.HandlerFunc{"/verify": writeJSON(tc.body)})
			oc, _ := setupTestClient(t, ts, "PUSH")

			tok, err := verifyMfa(oc, "", &creds.LoginDetails{}, factorsResp(ts.URL, [3]string{"OKTA", "push", "f1"}))
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.token, tok)
		})
	}
}

func TestVerifyMfa_VerifyEndpointDown(t *testing.T) {
	ts := flowServer(t, nil)
	oc, _ := setupTestClient(t, ts, "AUTO")
	resp := strings.ReplaceAll(factorsResp(ts.URL, [3]string{"OKTA", "sms", "f1"}), ts.URL, "http://127.0.0.1:1")

	_, err := verifyMfa(oc, "", &creds.LoginDetails{}, resp)
	assert.ErrorContains(t, err, "error retrieving verify response")
}

func TestVerifyMfa_WebAuthnNoDevice(t *testing.T) {
	ts := flowServer(t, map[string]http.HandlerFunc{
		"/verify": writeJSON(`{"status":"MFA_CHALLENGE","_embedded":{"factor":{"_embedded":{"challenge":{"challenge":"n"}},"profile":{"credentialId":"c","version":"U2F_V2"}}}}`),
	})
	oc, _ := setupTestClient(t, ts, "FIDO")

	// no U2F device on a test host, and the system WebAuthn fallback is unavailable
	_, err := verifyMfa(oc, "okta.example", &creds.LoginDetails{}, factorsResp(ts.URL, [3]string{"FIDO", "webauthn", "f1"}))
	assert.Error(t, err)
}

type errFinder struct{ err error }

func (e errFinder) findDevice() (u2fhost.Device, error) { return nil, e.err }

func TestNewClients_NoDevice(t *testing.T) {
	_, err := NewFidoClient("n", "app", "v", "kh", "st", errFinder{errNoDeviceFound})
	assert.Equal(t, errNoDeviceFound, err)
	_, err = NewDUOU2FClient("n", "app", "v", "kh", "st", errFinder{errNoDeviceFound})
	assert.Equal(t, errNoDeviceFound, err)
}

func TestFidoClient_ChallengeErrors(t *testing.T) {
	nodev := FidoClient{}
	_, err := nodev.ChallengeU2F()
	assert.ErrorContains(t, err, "No Device Found")

	dev := &mocks.U2FDevice{}
	dev.On("Authenticate", mockAnyAuthReq).Return((*u2fhost.AuthenticateResponse)(nil), fmt.Errorf("device exploded"))
	dev.On("Close").Return()
	c := FidoClient{Device: dev, ChallengeNonce: "n", AppID: "app", KeyHandle: "kh", StateToken: "st"}
	_, err = c.ChallengeU2F()
	assert.EqualError(t, err, "device exploded")

	dd := &DUOU2FClient{}
	_, err = dd.ChallengeU2F()
	assert.ErrorContains(t, err, "No Device Found")

	dev2 := &mocks.U2FDevice{}
	dev2.On("Authenticate", mockAnyAuthReq).Return((*u2fhost.AuthenticateResponse)(nil), fmt.Errorf("duo device exploded"))
	dev2.On("Close").Return()
	d2 := DUOU2FClient{Device: dev2, ChallengeNonce: "n", AppID: "app", KeyHandle: "kh", StateToken: "st"}
	_, err = d2.ChallengeU2F()
	assert.EqualError(t, err, "duo device exploded")
}

func TestU2FDeviceFinder_NoDevice(t *testing.T) {
	_, err := new(U2FDeviceFinder).findDevice()
	// CI and dev hosts have no token plugged in; either outcome must be a clean error or a device.
	if err != nil {
		assert.NotEmpty(t, err.Error())
	}
}
