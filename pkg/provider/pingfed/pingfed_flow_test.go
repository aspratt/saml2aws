package pingfed

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/mocks"
	"github.com/versent/saml2aws/v2/pkg/cfg"
	"github.com/versent/saml2aws/v2/pkg/creds"
	"github.com/versent/saml2aws/v2/pkg/prompter"
	"github.com/versent/saml2aws/v2/pkg/provider"
)

const flowSAMLResponse = "<samlp:Response/>"

func readExample(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("example/" + name)
	require.Nil(t, err)
	return data
}

// serveExample returns the example page with its absolute example.com URLs
// pointed at the test server, whose address is only known after it starts.
func serveExample(t *testing.T, ts func() *httptest.Server, name string) []byte {
	return bytes.ReplaceAll(readExample(t, name), []byte("https://sso.example.com"), []byte(ts().URL))
}

// loginErrorPage is the login page returned with a server error above the form.
func loginErrorPage(t *testing.T) []byte {
	t.Helper()
	return bytes.Replace(readExample(t, "login.html"), []byte(`<form id="login-form"`),
		[]byte(`<div class="ping-error">
            Invalid username, password, or account is not authorised.
          </div><form id="login-form"`), 1)
}

func samlTargetPage(base string) string {
	return fmt.Sprintf(`<html><body><form method="post" action="%s/saml"><input type="hidden" name="SAMLResponse" value="%s"/></form></body></html>`,
		base, base64.StdEncoding.EncodeToString([]byte(flowSAMLResponse)))
}

func newFlowClient(t *testing.T, ts *httptest.Server) *Client {
	ac, err := New(&cfg.IDPAccount{SkipVerify: true, TargetURL: ts.URL + "/saml", AmazonWebservicesURN: "urn:amazon:webservices"})
	require.Nil(t, err)
	return ac
}

func TestAuthenticateFirstAdapter(t *testing.T) {
	posted := make(chan url.Values, 1)
	var ts *httptest.Server
	ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/idp/startSSO.ping":
			_, _ = w.Write(readExample(t, "first-adapter.html"))
		case r.Method == http.MethodPost && r.URL.Path == "/as/m8pSR6nSxN/resume/as/authorization.ping":
			_ = r.ParseForm()
			posted <- r.PostForm
			_, _ = fmt.Fprint(w, samlTargetPage(ts.URL))
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer ts.Close()

	got, err := newFlowClient(t, ts).Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "user@domain"})
	require.Nil(t, err)
	require.Equal(t, base64.StdEncoding.EncodeToString([]byte(flowSAMLResponse)), got)

	form := <-posted
	require.Equal(t, "user@domain", form.Get("subject"))
	require.Equal(t, "false", form.Get("cancel.identifier.selection"))
}

// A page that has both a password field and a "subject" input was a login page
// before first-adapter support and must still be handled as one.
func TestAuthenticateLoginPageWithSubjectFieldStaysLogin(t *testing.T) {
	posted := make(chan url.Values, 1)
	var ts *httptest.Server
	ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/idp/startSSO.ping":
			page := bytes.Replace(serveExample(t, func() *httptest.Server { return ts }, "login.html"),
				[]byte(`<input id="passwordInput"`), []byte(`<input type="hidden" name="subject" value=""/><input id="passwordInput"`), 1)
			_, _ = w.Write(page)
		case r.Method == http.MethodPost && r.URL.Path == "/idp/resumeSAML20/idp/startSSO.ping":
			_ = r.ParseForm()
			posted <- r.PostForm
			_, _ = fmt.Fprint(w, samlTargetPage(ts.URL))
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer ts.Close()

	_, err := newFlowClient(t, ts).Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "user", Password: "secret"})
	require.Nil(t, err)

	form := <-posted
	require.Equal(t, "user", form.Get("pf.username"))
	require.Equal(t, "secret", form.Get("pf.pass"))
}

func TestAuthenticateReportsRefusedCredentials(t *testing.T) {
	requests := 0
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests > 4 {
			http.Error(w, "credentials were resubmitted in a loop", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(loginErrorPage(t))
	}))
	defer ts.Close()

	_, err := newFlowClient(t, ts).Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "user", Password: "wrong"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "Invalid username, password, or account is not authorised.")
	require.Equal(t, 1, requests, "credentials must not be resubmitted")
}

func TestAuthenticateReportsLockedAccount(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(readExample(t, "account-locked.html"))
	}))
	defer ts.Close()

	_, err := newFlowClient(t, ts).Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "user", Password: "secret"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "Your account has been locked. Contact your administrator.")
}

func TestDocAuthFailure(t *testing.T) {
	for file, want := range map[string]bool{
		"login.html":          false,
		"login2.html":         false,
		"otp.html":            false,
		"swipe.html":          false,
		"swipe-number.html":   false,
		"form-redirect.html":  false,
		"webauthn.html":       false,
		"first-adapter.html":  false,
		"account-locked.html": true,
	} {
		doc := mustDoc(t, readExample(t, file))
		_, got := docAuthFailure(doc)
		require.Equal(t, want, got, file)
	}

	_, got := docAuthFailure(mustDoc(t, loginErrorPage(t)))
	require.True(t, got)

	// an empty placeholder is not a failure
	_, got = docAuthFailure(mustDoc(t, []byte(`<html><body><div class="ping-error">  </div></body></html>`)))
	require.False(t, got)
}

func TestHandleOTPUsesMFATokenOnce(t *testing.T) {
	pr := &mocks.Prompter{}
	prompter.SetPrompter(pr)
	pr.Mock.On("StringRequired", "Enter passcode").Return("111111")

	loginDetails := &creds.LoginDetails{MFAToken: "424242"}
	ctx := ctxWithLogin(loginDetails)
	doc := mustDoc(t, readExample(t, "otp.html"))
	ac := newOTPClient(t)

	ctx, req, err := ac.handleOTP(ctx, doc, otpURL)
	require.Nil(t, err)
	require.Contains(t, readBody(t, req), "otp=424242")
	require.Equal(t, "424242", loginDetails.MFAToken, "caller's login details must not be modified")
	pr.AssertNotCalled(t, "StringRequired", "Enter passcode")

	// the OTP page comes back (token rejected): prompt instead of resending the token
	_, req, err = ac.handleOTP(ctx, doc, otpURL)
	require.Nil(t, err)
	require.Contains(t, readBody(t, req), "otp=111111")
}

var otpURL = &url.URL{Scheme: "https", Host: "authenticator.pingone.com", Path: "/pingid/ppm/auth/otp"}

func mustDoc(t *testing.T, data []byte) *goquery.Document {
	t.Helper()
	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(data))
	require.Nil(t, err)
	return doc
}

func ctxWithLogin(loginDetails *creds.LoginDetails) context.Context {
	return context.WithValue(context.Background(), ctxKey("login"), loginDetails)
}

func newOTPClient(t *testing.T) *Client {
	jar, err := cookiejar.New(&cookiejar.Options{})
	require.Nil(t, err)
	return &Client{client: &provider.HTTPClient{Client: http.Client{Jar: jar}, Options: &provider.HTTPClientOptions{}}}
}

func readBody(t *testing.T, req *http.Request) string {
	t.Helper()
	b, err := io.ReadAll(req.Body)
	require.Nil(t, err)
	return string(b)
}
