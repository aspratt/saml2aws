package keycloak

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/mocks"
	"github.com/versent/saml2aws/v2/pkg/cfg"
	"github.com/versent/saml2aws/v2/pkg/creds"
	"github.com/versent/saml2aws/v2/pkg/prompter"
)

func flowLoginPage(action string) string {
	return fmt.Sprintf(`<html><body><form action="%s" method="post">
<input name="username" type="text"/><input name="password" type="password"/>
<input name="credentialId" type="hidden" value="cid"/><input type="text"/>
<input name="login" type="submit" value="Log in"/></form></body></html>`, action)
}

func flowOtpPage(action string) string {
	return fmt.Sprintf(`<form action="%s" method="post"><input id="otp" name="otp" type="text"/></form>`, action)
}

func flowSAMLPage(value string) string {
	return fmt.Sprintf(`<form action="https://signin.example.com/saml"><input type="hidden" name="SAMLResponse" value="%s"/></form>`, value)
}

func newFlowClient(t *testing.T) *Client {
	t.Helper()
	kc, err := New(&cfg.IDPAccount{})
	require.NoError(t, err)
	return kc
}

func useMockPrompter(t *testing.T) *mocks.Prompter {
	t.Helper()
	prev := prompter.ActivePrompter
	pr := &mocks.Prompter{}
	prompter.SetPrompter(pr)
	t.Cleanup(func() { prompter.SetPrompter(prev) })
	return pr
}

func closedServerURL() string {
	ts := httptest.NewServer(http.NotFoundHandler())
	u := ts.URL
	ts.Close()
	return u
}

func TestNew(t *testing.T) {
	kc, err := New(&cfg.IDPAccount{})
	require.NoError(t, err)
	require.NotNil(t, kc.client)
	require.NotNil(t, kc.authErrorValidator)

	_, err = New(&cfg.IDPAccount{KCAuthErrorMessage: "(unclosed"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "error customizing auth error validator")
}

func TestReencodeAsURLEncoding(t *testing.T) {
	out, err := reencodeAsURLEncoding("+/+/")
	require.NoError(t, err)
	require.Equal(t, "-_-_", out)

	_, err = reencodeAsURLEncoding("not base64!")
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid base64 encoding")
}

func TestExtractSubmitURLAndSamlEdgeCases(t *testing.T) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(`<form><input name="x"/></form>`))
	require.NoError(t, err)
	_, err = extractSubmitURL(doc)
	require.Error(t, err)

	doc, err = goquery.NewDocumentFromReader(strings.NewReader(`<input name="SAMLResponse"/>`))
	require.NoError(t, err)
	_, err = extractSamlResponse(doc)
	require.EqualError(t, err, "unable to locate saml assertion value")
}

func TestUpdateOTPFormDataSelectsCurrentCredential(t *testing.T) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(kcOtpPage("/x", 2))))
	require.NoError(t, err)
	form := url.Values{}
	authCtx := &authContext{mfaToken: "111111", authenticatorIndex: 1}
	doc.Find("input").Each(func(i int, s *goquery.Selection) {
		updateOTPFormData(authCtx, form, s)
	})
	require.Equal(t, "cred-1", form.Get("selectedCredentialId"))
	require.Equal(t, "111111", form.Get("totp"))
}

func TestAuthenticate_LoginSuccessSendsCredentialsAndCookies(t *testing.T) {
	var ts *httptest.Server
	var gotForm url.Values
	var gotCookies []*http.Cookie
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			http.SetCookie(w, &http.Cookie{Name: "AUTH_SESSION_ID", Value: "sess-1"})
			http.SetCookie(w, &http.Cookie{Name: "EXPIRED_COOKIE", Value: "old", MaxAge: -1})
			http.SetCookie(w, &http.Cookie{Name: "OTHER_PATH", Value: "nope", Path: "/other"})
			_, _ = w.Write([]byte(flowLoginPage(ts.URL + "/submit")))
			return
		}
		_ = r.ParseForm()
		gotForm = r.PostForm
		gotCookies = r.Cookies()
		_, _ = w.Write([]byte(flowSAMLPage("saml-ok")))
	}))
	defer ts.Close()

	kc := newFlowClient(t)
	saml, err := kc.Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "alice", Password: "s3cret"})
	require.NoError(t, err)
	require.Equal(t, "saml-ok", saml)
	require.Equal(t, "alice", gotForm.Get("username"))
	require.Equal(t, "s3cret", gotForm.Get("password"))
	require.Equal(t, "cid", gotForm.Get("credentialId"))
	require.Len(t, gotCookies, 1, "cookies must not be duplicated and expired/other-path cookies must not be sent")
	require.Equal(t, "AUTH_SESSION_ID", gotCookies[0].Name)
	require.Equal(t, "sess-1", gotCookies[0].Value)
}

func TestAuthenticate_PromptsForOTPWhenNoTokenSupplied(t *testing.T) {
	pr := useMockPrompter(t)
	pr.Mock.On("RequestSecurityCode", "000000").Return("654321")

	var ts *httptest.Server
	var gotOTP string
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet:
			_, _ = w.Write([]byte(flowLoginPage(ts.URL + "/submit")))
		case r.URL.Path == "/submit":
			_, _ = w.Write([]byte(flowOtpPage(ts.URL + "/otp")))
		default:
			_ = r.ParseForm()
			gotOTP = r.PostForm.Get("otp")
			_, _ = w.Write([]byte(flowSAMLPage("saml-mfa")))
		}
	}))
	defer ts.Close()

	kc := newFlowClient(t)
	saml, err := kc.Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.NoError(t, err)
	require.Equal(t, "saml-mfa", saml)
	require.Equal(t, "654321", gotOTP)
	pr.Mock.AssertNumberOfCalls(t, "RequestSecurityCode", 1)
}

func TestAuthenticate_InvalidPasswordReturnsError(t *testing.T) {
	var ts *httptest.Server
	posts := 0
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts++
			_, _ = w.Write([]byte(`<span id="input-error">Invalid username or password.</span>` + flowLoginPage(ts.URL)))
			return
		}
		_, _ = w.Write([]byte(flowLoginPage(ts.URL + "/submit")))
	}))
	defer ts.Close()

	kc := newFlowClient(t)
	saml, err := kc.Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "bad"})
	require.Error(t, err)
	require.Empty(t, saml)
	require.Contains(t, err.Error(), "unable to locate saml response")
	require.Equal(t, 1, posts)
}

func TestAuthenticate_FollowsUnauthorizedLoginPage(t *testing.T) {
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			_, _ = w.Write([]byte(flowSAMLPage("saml-401")))
		case r.URL.Path == "/start":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`<form action="` + ts.URL + `/form"></form>`))
		default:
			_, _ = w.Write([]byte(flowLoginPage(ts.URL + "/submit")))
		}
	}))
	defer ts.Close()

	kc := newFlowClient(t)
	saml, err := kc.Authenticate(&creds.LoginDetails{URL: ts.URL + "/start", Username: "u", Password: "p"})
	require.NoError(t, err)
	require.Equal(t, "saml-401", saml)
}

func TestGetLoginForm_Errors(t *testing.T) {
	t.Run("connection error", func(t *testing.T) {
		kc := newFlowClient(t)
		_, _, _, err := kc.getLoginForm(&creds.LoginDetails{URL: closedServerURL()})
		require.Error(t, err)
		require.Contains(t, err.Error(), "error retrieving form")
	})

	t.Run("no submit form", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`<html><body>nothing</body></html>`))
		}))
		defer ts.Close()
		kc := newFlowClient(t)
		_, _, _, err := kc.getLoginForm(&creds.LoginDetails{URL: ts.URL})
		require.Error(t, err)
		require.Contains(t, err.Error(), "unable to locate IDP authentication form submit URL")
	})

	t.Run("unauthorized without form", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer ts.Close()
		kc := newFlowClient(t)
		_, _, _, err := kc.getLoginForm(&creds.LoginDetails{URL: ts.URL})
		require.Error(t, err)
		require.Contains(t, err.Error(), "unable to locate IDP authentication form submit URL")
	})

	t.Run("broker federation unreachable", func(t *testing.T) {
		// The federated URL is built as https://<hostname><href>, so on a
		// loopback test server it cannot be reached and must fail cleanly.
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`<a id="social-corp" href="/broker/corp/login">Corp</a>`))
		}))
		defer ts.Close()
		kc := newFlowClient(t)
		_, _, _, err := kc.getLoginForm(&creds.LoginDetails{URL: ts.URL, KCBroker: "corp"})
		require.Error(t, err)
		require.Contains(t, err.Error(), "error retrieving federated form")
	})
}

func TestDoAuthenticate_ErrorPaths(t *testing.T) {
	t.Run("login form retrieval fails", func(t *testing.T) {
		kc := newFlowClient(t)
		_, err := kc.Authenticate(&creds.LoginDetails{URL: closedServerURL()})
		require.Error(t, err)
		require.Contains(t, err.Error(), "error retrieving login form from idp")
	})

	t.Run("login post fails", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(flowLoginPage(closedServerURL() + "/submit")))
		}))
		defer ts.Close()
		kc := newFlowClient(t)
		_, err := kc.Authenticate(&creds.LoginDetails{URL: ts.URL})
		require.EqualError(t, err, "error submitting login form")
	})

	t.Run("otp form without submit url", func(t *testing.T) {
		var ts *httptest.Server
		ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(flowLoginPage(ts.URL + "/submit")))
				return
			}
			_, _ = w.Write([]byte(`<form><input id="otp" name="otp"/></form>`))
		}))
		defer ts.Close()
		kc := newFlowClient(t)
		_, err := kc.Authenticate(&creds.LoginDetails{URL: ts.URL, MFAToken: "1"})
		require.Error(t, err)
		require.Contains(t, err.Error(), "unable to locate IDP totp form submit URL")
	})

	t.Run("otp post fails", func(t *testing.T) {
		var ts *httptest.Server
		ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(flowLoginPage(ts.URL + "/submit")))
				return
			}
			_, _ = w.Write([]byte(flowOtpPage(closedServerURL() + "/otp")))
		}))
		defer ts.Close()
		kc := newFlowClient(t)
		_, err := kc.Authenticate(&creds.LoginDetails{URL: ts.URL, MFAToken: "1"})
		require.Error(t, err)
		require.Contains(t, err.Error(), "error posting totp form")
	})

	t.Run("webauthn without credentials", func(t *testing.T) {
		var ts *httptest.Server
		ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(flowLoginPage(ts.URL + "/submit")))
				return
			}
			_, _ = w.Write([]byte(`<form id="webauth" action="/wa"></form>`))
		}))
		defer ts.Close()
		kc := newFlowClient(t)
		_, err := kc.Authenticate(&creds.LoginDetails{URL: ts.URL})
		require.Error(t, err)
		require.Contains(t, err.Error(), "could not extract Webauthn parameters")
	})

	t.Run("webauthn without submit url", func(t *testing.T) {
		var ts *httptest.Server
		ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(flowLoginPage(ts.URL + "/submit")))
				return
			}
			_, _ = w.Write([]byte(`<form id="webauth"><input name="authn_use_chk" value="c1"/></form>`))
		}))
		defer ts.Close()
		kc := newFlowClient(t)
		_, err := kc.Authenticate(&creds.LoginDetails{URL: ts.URL})
		require.Error(t, err)
		require.Contains(t, err.Error(), "unable to locate IDP Webauthn form submit URL")
	})
}

func TestPostFormRequestErrors(t *testing.T) {
	kc := newFlowClient(t)

	_, err := kc.postLoginForm("http://bad host/\x7f", url.Values{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "error building authentication request")

	_, err = kc.postLoginForm(closedServerURL(), url.Values{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "error retrieving login form")

	doc, perr := goquery.NewDocumentFromReader(bytes.NewReader(kcOtpPage("/x", 1)))
	require.NoError(t, perr)

	_, err = kc.postTotpForm(&authContext{mfaToken: "1"}, "http://bad host/\x7f", doc)
	require.Error(t, err)
	require.Contains(t, err.Error(), "error building MFA request")

	_, err = kc.postTotpForm(&authContext{mfaToken: "1"}, closedServerURL(), doc)
	require.Error(t, err)
	require.Contains(t, err.Error(), "error retrieving content")
}
