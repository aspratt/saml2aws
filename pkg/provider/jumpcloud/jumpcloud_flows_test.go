package jumpcloud

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	u2fhost "github.com/marshallbrekka/go-u2fhost"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/mocks"
	"github.com/versent/saml2aws/v2/pkg/cfg"
	"github.com/versent/saml2aws/v2/pkg/creds"
	"github.com/versent/saml2aws/v2/pkg/prompter"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// newFlowClient returns a client whose requests are served in-process by h.
func newFlowClient(t *testing.T, mfa string, h http.HandlerFunc) *Client {
	t.Helper()
	jc, err := New(&cfg.IDPAccount{Provider: "JumpCloud", MFA: mfa})
	require.NoError(t, err)
	jc.client.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		h(rec, r)
		return rec.Result(), nil
	})
	return jc
}

func setMockPrompter(t *testing.T) *mocks.Prompter {
	t.Helper()
	pr := &mocks.Prompter{}
	prompter.SetPrompter(pr)
	t.Cleanup(func() { prompter.SetPrompter(prompter.NewCli()) })
	return pr
}

const samlPage = `<html><form><input type="hidden" name="RelayState" value="x"/><input name="SAMLResponse" value="assertion-value"/></form></html>`

func mfaBody(factors string) string {
	return `{"message":"MFA required.","factors":` + factors + `}`
}

func flowHandler(authStatus int, authBody string, extra http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.String() == xsrfURL:
			_, _ = w.Write([]byte(`{"xsrf":"tok"}`))
		case r.URL.String() == authSubmitURL:
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), `"OTP":"123456"`) {
				_, _ = w.Write([]byte(`{"redirectTo":"https://sso.jumpcloud.com/saml2/app"}`))
				return
			}
			w.WriteHeader(authStatus)
			_, _ = w.Write([]byte(authBody))
		case r.URL.Host == "sso.jumpcloud.com":
			_, _ = w.Write([]byte(samlPage))
		default:
			if extra != nil {
				extra(w, r)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

func TestAuthenticateNoMFA(t *testing.T) {
	jc := newFlowClient(t, "Auto", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.String() == xsrfURL:
			_, _ = w.Write([]byte(`{"xsrf":"tok"}`))
		case r.URL.String() == authSubmitURL:
			require.Equal(t, "tok", r.Header.Get("X-Xsrftoken"))
			_, _ = w.Write([]byte(`{"redirectTo":"https://sso.jumpcloud.com/saml2/app"}`))
		default:
			_, _ = w.Write([]byte(samlPage))
		}
	})
	got, err := jc.Authenticate(&creds.LoginDetails{URL: "https://sso.jumpcloud.com/saml2/app", Username: "u", Password: "p"})
	require.NoError(t, err)
	require.Equal(t, "assertion-value", got)
}

func TestAuthenticateTOTP(t *testing.T) {
	jc := newFlowClient(t, "Auto", flowHandler(401, mfaBody(`[{"type":"totp","status":"available"}]`), nil))
	got, err := jc.Authenticate(&creds.LoginDetails{URL: "https://sso.jumpcloud.com/x", Username: "u", Password: "p", MFAToken: "123456"})
	require.NoError(t, err)
	require.Equal(t, "assertion-value", got)
	require.Equal(t, IdentifierTotpMfa, jc.mfa)
}

func TestAuthenticateTOTPPrompt(t *testing.T) {
	pr := setMockPrompter(t)
	pr.On("StringRequired", "MFA Token").Return("123456")
	jc := newFlowClient(t, "totp", flowHandler(401, mfaBody(`[{"type":"totp","status":"available"},{"type":"duo","status":"available"}]`), nil))
	got, err := jc.Authenticate(&creds.LoginDetails{URL: "https://sso.jumpcloud.com/x"})
	require.NoError(t, err)
	require.Equal(t, "assertion-value", got)
	pr.AssertExpectations(t)
}

func TestAuthenticateErrors(t *testing.T) {
	t.Run("other 401 message", func(t *testing.T) {
		jc := newFlowClient(t, "Auto", flowHandler(401, `{"message":"bad password"}`, nil))
		got, _ := jc.Authenticate(&creds.LoginDetails{URL: "https://sso.jumpcloud.com/x"})
		require.Empty(t, got)
	})
	t.Run("unexpected status", func(t *testing.T) {
		jc := newFlowClient(t, "Auto", flowHandler(500, ``, nil))
		got, _ := jc.Authenticate(&creds.LoginDetails{URL: "https://sso.jumpcloud.com/x"})
		require.Empty(t, got)
	})
	t.Run("bad redirect json", func(t *testing.T) {
		jc := newFlowClient(t, "Auto", flowHandler(200, `not json`, nil))
		_, err := jc.Authenticate(&creds.LoginDetails{URL: "https://sso.jumpcloud.com/x"})
		require.Error(t, err)
	})
	t.Run("transport failure", func(t *testing.T) {
		jc := newFlowClient(t, "Auto", nil)
		jc.client.Transport = rtFunc(func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF })
		_, err := jc.Authenticate(&creds.LoginDetails{})
		require.Error(t, err)
	})
	t.Run("xsrf ok then auth transport failure", func(t *testing.T) {
		jc := newFlowClient(t, "Auto", nil)
		jc.client.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() == xsrfURL {
				rec := httptest.NewRecorder()
				_, _ = rec.Write([]byte(`{"xsrf":"t"}`))
				return rec.Result(), nil
			}
			return nil, io.ErrUnexpectedEOF
		})
		_, err := jc.Authenticate(&creds.LoginDetails{})
		require.Error(t, err)
	})
	t.Run("no mfa options", func(t *testing.T) {
		jc := newFlowClient(t, "Auto", flowHandler(401, mfaBody(`[{"type":"totp","status":"unavailable"},{"type":"sms","status":"available"}]`), nil))
		_, err := jc.Authenticate(&creds.LoginDetails{URL: "https://sso.jumpcloud.com/x"})
		require.EqualError(t, err, "No MFA options available")
	})
}

func TestGetUserOption(t *testing.T) {
	both := []byte(mfaBody(`[{"type":"totp","status":"available"},{"type":"push","status":"available"}]`))

	jc := &Client{mfa: "Push"}
	opt, err := jc.getUserOption(both)
	require.NoError(t, err)
	require.Equal(t, IdentifierJumpCloudProtect, opt)

	pr := setMockPrompter(t)
	pr.On("Choose", mock.Anything, mock.Anything).Return(1)
	jc = &Client{mfa: "Auto"}
	opt, err = jc.getUserOption(both)
	require.NoError(t, err)
	require.Equal(t, IdentifierJumpCloudProtect, opt)

	jc = &Client{mfa: "Auto"}
	opt, err = jc.getUserOption([]byte(mfaBody(`[{"type":"duo","status":"available"}]`)))
	require.NoError(t, err)
	require.Equal(t, IdentifierDuoMfa, opt)
}

func TestVerifyMFAPush(t *testing.T) {
	jc := newFlowClient(t, "push", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/userconsole/auth/push":
			_, _ = w.Write([]byte(`{"id":"abc","status":"accepted","expiresAt":"2999-01-01T00:00:00Z"}`))
		case r.URL.Path == "/userconsole/auth/push/abc/login":
			_, _ = w.Write([]byte(`{"redirectTo":"https://sso.jumpcloud.com/saml2/app"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	res, err := jc.verifyMFA(authSubmitURL, &creds.LoginDetails{}, AuthRequest{}, []byte(mfaBody(`[{"type":"push","status":"available"}]`)), "tok")
	require.NoError(t, err)
	require.Equal(t, 200, res.StatusCode)
}

func TestVerifyMFAWebAuthn(t *testing.T) {
	body := []byte(mfaBody(`[{"type":"webauthn","status":"available"}]`))
	t.Run("no credentials", func(t *testing.T) {
		jc := newFlowClient(t, "webauthn", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"publicKey":{"challenge":"c","rpId":"r","allowCredentials":[]}}`))
		})
		_, err := jc.verifyMFA(authSubmitURL, &creds.LoginDetails{}, AuthRequest{}, body, "tok")
		require.ErrorContains(t, err, "unsupported case")
	})
	t.Run("credential without id", func(t *testing.T) {
		jc := newFlowClient(t, "webauthn", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"publicKey":{"challenge":"c","rpId":"r","allowCredentials":[{"type":"public-key"}]}}`))
		})
		_, err := jc.verifyMFA(authSubmitURL, &creds.LoginDetails{}, AuthRequest{}, body, "tok")
		require.ErrorContains(t, err, "can't find key handle")
	})
	t.Run("get failure", func(t *testing.T) {
		jc := newFlowClient(t, "webauthn", nil)
		jc.client.Transport = rtFunc(func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF })
		_, err := jc.verifyMFA(authSubmitURL, &creds.LoginDetails{}, AuthRequest{}, body, "tok")
		require.Error(t, err)
	})
}

func duoHandler(sidInput string, promptStat string, statusResult string, finalStat string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.String() == duoAuthSubmitURL && r.Method == "GET":
			_, _ = w.Write([]byte(`{"api_host":"duo.test","sig_request":"TX:APP","token":"jt"}`))
		case r.URL.Path == "/frame/web/v1/auth":
			_, _ = w.Write([]byte(sidInput))
		case r.URL.Path == "/frame/prompt":
			_, _ = w.Write([]byte(promptStat))
		case r.URL.Path == "/frame/status":
			_, _ = w.Write([]byte(statusResult))
		case r.URL.Path == "/frame/result":
			_, _ = w.Write([]byte(finalStat))
		case r.URL.String() == duoAuthSubmitURL && r.Method == "POST":
			_, _ = w.Write([]byte(`{"redirectTo":"https://sso.jumpcloud.com/saml2/app"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

const (
	duoSID    = `<form><input name="sid" value="a&#43;b"/></form>`
	duoOK     = `{"stat":"OK","response":{"txid":"t1"}}`
	duoStatOK = `{"response":{"result":"SUCCESS","result_url":"/frame/result","sid":"s2","status":"ok"}}`
	duoFinal  = `{"stat":"OK","response":{"cookie":"ck"}}`
)

func TestVerifyMFADuo(t *testing.T) {
	body := []byte(mfaBody(`[{"type":"duo","status":"available"}]`))

	t.Run("push", func(t *testing.T) {
		jc := newFlowClient(t, "duo", duoHandler(duoSID, duoOK, duoStatOK, duoFinal))
		res, err := jc.verifyMFA(authSubmitURL, &creds.LoginDetails{DuoMFAOption: "Duo Push"}, AuthRequest{}, body, "tok")
		require.NoError(t, err)
		require.Equal(t, 200, res.StatusCode)
	})
	t.Run("passcode", func(t *testing.T) {
		pr := setMockPrompter(t)
		pr.On("StringRequired", "Enter passcode").Return("999999")
		jc := newFlowClient(t, "duo", duoHandler(duoSID, duoOK, duoStatOK, duoFinal))
		res, err := jc.verifyMFA(authSubmitURL, &creds.LoginDetails{DuoMFAOption: "Passcode"}, AuthRequest{}, body, "tok")
		require.NoError(t, err)
		require.Equal(t, 200, res.StatusCode)
		pr.AssertExpectations(t)
	})
	t.Run("prompted option", func(t *testing.T) {
		pr := setMockPrompter(t)
		pr.On("Choose", mock.Anything, mock.Anything).Return(0)
		jc := newFlowClient(t, "duo", duoHandler(duoSID, duoOK, duoStatOK, duoFinal))
		res, err := jc.verifyMFA(authSubmitURL, &creds.LoginDetails{}, AuthRequest{}, body, "tok")
		require.NoError(t, err)
		require.Equal(t, 200, res.StatusCode)
	})
	t.Run("config non-200", func(t *testing.T) {
		jc := newFlowClient(t, "duo", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
		_, err := jc.verifyMFA(authSubmitURL, &creds.LoginDetails{}, AuthRequest{}, body, "tok")
		require.ErrorContains(t, err, "non 200")
	})
	t.Run("missing sid", func(t *testing.T) {
		jc := newFlowClient(t, "duo", duoHandler(`<form></form>`, duoOK, duoStatOK, duoFinal))
		res, _ := jc.verifyMFA(authSubmitURL, &creds.LoginDetails{DuoMFAOption: "Duo Push"}, AuthRequest{}, body, "tok")
		require.Nil(t, res)
	})
	t.Run("prompt rejected", func(t *testing.T) {
		jc := newFlowClient(t, "duo", duoHandler(duoSID, `{"stat":"FAIL"}`, duoStatOK, duoFinal))
		res, _ := jc.verifyMFA(authSubmitURL, &creds.LoginDetails{DuoMFAOption: "Duo Push"}, AuthRequest{}, body, "tok")
		require.Nil(t, res)
	})
	t.Run("result not ok", func(t *testing.T) {
		jc := newFlowClient(t, "duo", duoHandler(duoSID, duoOK, duoStatOK, `{"stat":"FAIL","message":"nope"}`))
		_, err := jc.verifyMFA(authSubmitURL, &creds.LoginDetails{DuoMFAOption: "Duo Push"}, AuthRequest{}, body, "tok")
		require.ErrorContains(t, err, "nope")
	})
	t.Run("no cookie", func(t *testing.T) {
		jc := newFlowClient(t, "duo", duoHandler(duoSID, duoOK, duoStatOK, `{"stat":"OK","response":{}}`))
		_, err := jc.verifyMFA(authSubmitURL, &creds.LoginDetails{DuoMFAOption: "Duo Push"}, AuthRequest{}, body, "tok")
		require.ErrorContains(t, err, "response.cookie")
	})
}

func TestVerifyMFANoOption(t *testing.T) {
	jc := &Client{mfa: "Auto"}
	_, err := jc.verifyMFA(authSubmitURL, &creds.LoginDetails{}, AuthRequest{}, []byte(`{"factors":[]}`), "tok")
	require.Error(t, err)
}

func TestUtilsAndHelpers(t *testing.T) {
	req, err := http.NewRequest("GET", "https://example.test", nil)
	require.NoError(t, err)
	ensureHeaders("x", req)
	require.Equal(t, "x", req.Header.Get("X-Xsrftoken"))
	require.Equal(t, "application/json", req.Header.Get("Accept"))
	b, err := io.ReadAll(emptyJSONIOReader())
	require.NoError(t, err)
	require.Equal(t, "{}", string(b))

	enc, err := urlEncode("+/+/")
	require.NoError(t, err)
	require.Equal(t, "-_-_", enc)
	_, err = urlEncode("***")
	require.Error(t, err)
}

func TestFidoClientPaths(t *testing.T) {
	_, err := NewFidoClient("c", "r", "k", "t", &errFinder{err: errNoDeviceFound})
	require.ErrorIs(t, err, errNoDeviceFound)

	fc := FidoClient{}
	_, err = fc.ChallengeU2F()
	require.Error(t, err)

	_, err = (&U2FDeviceFinder{}).findDevice()
	require.Error(t, err)
}

type errFinder struct{ err error }

func (e *errFinder) findDevice() (u2fhost.Device, error) { return nil, e.err }
