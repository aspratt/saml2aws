package adfs2

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func setMockPrompter(t *testing.T) *mocks.Prompter {
	t.Helper()
	orig := prompter.ActivePrompter
	pr := &mocks.Prompter{}
	prompter.SetPrompter(pr)
	t.Cleanup(func() { prompter.SetPrompter(orig) })
	return pr
}

func newTestClient(t *testing.T, mfa string) *Client {
	t.Helper()
	acct := cfg.NewIDPAccount()
	acct.MFA = mfa
	acct.AmazonWebservicesURN = "urn:amazon:webservices"
	c, err := New(acct)
	require.NoError(t, err)
	return c
}

func TestAuthenticate_NTLMDefault(t *testing.T) {
	var gotQuery string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		_, _ = fmt.Fprint(w, `<form><input name="SAMLResponse" value="ntlm-saml"><input name="x" value="y"></form>`)
	}))
	defer ts.Close()

	out, err := newTestClient(t, "").Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.NoError(t, err)
	assert.Equal(t, "ntlm-saml", out)
	assert.Equal(t, "loginToRp=urn:amazon:webservices", gotQuery)
}

func TestAuthenticate_NTLMRedirect(t *testing.T) {
	var redirected bool
	mux := http.NewServeMux()
	mux.HandleFunc("/adfs/ls/IdpInitiatedSignOn.aspx", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusFound)
	})
	mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) {
		redirected = true
		_, _ = fmt.Fprint(w, `<input name="SAMLResponse" value="after-redirect">`)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	out, err := newTestClient(t, "").Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.NoError(t, err)
	assert.Equal(t, "after-redirect", out)
	assert.True(t, redirected)
}

func TestAuthenticate_NTLMErrors(t *testing.T) {
	c := newTestClient(t, "")
	_, err := c.Authenticate(&creds.LoginDetails{URL: "http://bad host"})
	require.Error(t, err)

	ts := httptest.NewServer(http.NotFoundHandler())
	addr := ts.URL
	ts.Close()
	_, err = c.Authenticate(&creds.LoginDetails{URL: addr})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "error retieving login form")
}

func TestAuthenticate_NTLMNoAssertion(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `<form><input name="other" value="x"></form>`)
	}))
	defer ts.Close()

	out, err := newTestClient(t, "").Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.NoError(t, err)
	assert.Empty(t, out)
}

type rsaIDP struct {
	mu    sync.Mutex
	hits  []string
	forms map[string]url.Values
}

func newRSAIDP(t *testing.T, v2 bool, needNextCode bool) *httptest.Server {
	t.Helper()
	state := &rsaIDP{forms: map[string]url.Values{}}
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		state.mu.Lock()
		state.hits = append(state.hits, r.URL.Path)
		state.forms[r.URL.Path] = r.PostForm
		state.mu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/adfs/ls/IdpInitiatedSignOn.aspx"):
			_, _ = fmt.Fprintf(w, `<form action="%s/auth"><input name="UserName"><input name="Password"></form>`, ts.URL)
		case r.URL.Path == "/auth":
			method := ""
			if v2 {
				method = "SecurIDv2Authentication"
			}
			_, _ = fmt.Fprintf(w, `<form action="%s/context"><input type="hidden" name="AuthMethod" value="%s"><input type="hidden" name="Ctx" value="c1"></form>`, ts.URL, method)
		case r.URL.Path == "/context":
			switch {
			case v2:
				_, _ = fmt.Fprintf(w, `<form action="%s/passcode"><input type="hidden" name="Ctx" value="c2"><input name="Passcode"></form>`, ts.URL)
			case needNextCode:
				_, _ = fmt.Fprintf(w, `<form action="%s/next"><input type="hidden" name="Ctx" value="c3"><input name="NextCode"></form>`, ts.URL)
			default:
				_, _ = fmt.Fprint(w, `<form><input name="SAMLResponse" value="rsa-saml"></form>`)
			}
		case r.URL.Path == "/passcode":
			_, _ = fmt.Fprint(w, `<form><input name="SAMLResponse" value="rsa-saml"></form>`)
		case r.URL.Path == "/next":
			_, _ = fmt.Fprint(w, `<form><input name="SAMLResponse" value="rsa-next-saml"></form>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	_ = state
	return ts
}

func TestAuthenticate_RSAv2Context(t *testing.T) {
	pr := setMockPrompter(t)
	pr.Mock.On("Password", "Enter passcode").Return("111111")

	ts := newRSAIDP(t, true, false)
	out, err := newTestClient(t, "RSA").Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.NoError(t, err)
	assert.Equal(t, "rsa-saml", out)
	pr.Mock.AssertExpectations(t)
}

func TestAuthenticate_RSANextCode(t *testing.T) {
	pr := setMockPrompter(t)
	pr.Mock.On("Password", "Enter passcode").Return("111111")
	pr.Mock.On("Password", "Enter nextCode").Return("222222")

	ts := newRSAIDP(t, false, true)
	out, err := newTestClient(t, "RSA").Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.NoError(t, err)
	assert.Equal(t, "rsa-next-saml", out)
	pr.Mock.AssertExpectations(t)
}

func TestRSA_Errors(t *testing.T) {
	c := newTestClient(t, "RSA")

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `<form action="/x"><input name="a" value="b"></form>`)
	}))
	addr := ts.URL
	ts.Close()

	_, err := c.Authenticate(&creds.LoginDetails{URL: addr})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "error retrieving login form from idp")

	_, err = c.authenticateRsa(&creds.LoginDetails{URL: "http://bad host"})
	require.Error(t, err)

	_, err = c.postLoginForm("http://bad host", url.Values{})
	require.Error(t, err)
	_, err = c.postLoginForm(addr, url.Values{})
	require.Error(t, err)

	_, err = c.postPasscodeForm("http://bad host", url.Values{})
	require.Error(t, err)
	_, err = c.postPasscodeForm(addr, url.Values{})
	require.Error(t, err)

	_, err = c.postRSAForm("http://bad host", url.Values{})
	require.Error(t, err)
	_, err = c.postRSAForm(addr, url.Values{})
	require.Error(t, err)
}

func TestRSA_PostErrorsWrapped(t *testing.T) {
	// the login form loads, but the follow-up POST target is unreachable
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `<form action="%s/post"><input name="UserName"></form>`, deadURL)
	}))
	defer ts.Close()

	_, err := newTestClient(t, "RSA").Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "error posting login form to idp")
}

func TestPostRSAForm_Success(t *testing.T) {
	var got url.Values
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got, _ = url.ParseQuery(string(body))
		_, _ = fmt.Fprint(w, `<input name="SAMLResponse" value="s">`)
	}))
	defer ts.Close()

	doc, err := newTestClient(t, "RSA").postRSAForm(ts.URL, url.Values{"k": {"v"}})
	require.NoError(t, err)
	assert.Equal(t, "v", got.Get("k"))
	out, err := extractSamlAssertion(doc)
	require.NoError(t, err)
	assert.Equal(t, "s", out)
}
