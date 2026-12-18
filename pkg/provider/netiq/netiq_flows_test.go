package netiq

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func htmlPage(body string) string {
	return "<html><body>" + body + "</body></html>"
}

func TestNew(t *testing.T) {
	c, err := New(&cfg.IDPAccount{SkipVerify: true}, "Auto")
	require.NoError(t, err)
	assert.Equal(t, "Auto", c.MFA)
}

func TestAuthenticate_FullFlow(t *testing.T) {
	pr := setMockPrompter(t)
	pr.Mock.On("StringRequired", "Enter concatenated pin and token").Return("1234token")

	var base string
	var gotPass, gotRsa url.Values
	mux := http.NewServeMux()
	mux.HandleFunc("/nidp/saml2/idpsend", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, htmlPage(`<script>getToContent('/nidp/app/login?id=1&sid=0', 'x');</script>`))
	})
	mux.HandleFunc("/nidp/app/login", func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "contentDiv", r.URL.Query().Get("uiDestination"))
		_, _ = fmt.Fprint(w, htmlPage(`<script>window.location.href='`+base+`/redirected';</script>`))
	})
	mux.HandleFunc("/redirected", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, htmlPage(`<form action="`+base+`/pass"><input name="Ecom_User_ID"><input name="Ecom_Password"></form>`))
	})
	mux.HandleFunc("/pass", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotPass = r.PostForm
		_, _ = fmt.Fprint(w, htmlPage(`<form action="`+base+`/rsa"><input name="Ecom_User_ID"><input name="Ecom_Token"></form>`))
	})
	mux.HandleFunc("/rsa", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotRsa = r.PostForm
		_, _ = fmt.Fprint(w, htmlPage(`<form><input name="SAMLResponse" value="assertion-data"></form>`))
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	base = ts.URL

	c, err := New(&cfg.IDPAccount{}, "Auto")
	require.NoError(t, err)
	out, err := c.Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.NoError(t, err)
	assert.Equal(t, "assertion-data", out)
	assert.Equal(t, "u", gotPass.Get("Ecom_User_ID"))
	assert.Equal(t, "p", gotPass.Get("Ecom_Password"))
	assert.Equal(t, "1234token", gotRsa.Get("Ecom_Token"))
}

func TestAuthenticate_PrivilegedMFA(t *testing.T) {
	var gotPath string
	mux := http.NewServeMux()
	mux.HandleFunc("/nidp/saml2/idpsend", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, htmlPage(`<script>getToContent('/ignored', 'x');</script>`))
	})
	mux.HandleFunc("/nidp/app/login", func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawQuery
		_, _ = fmt.Fprint(w, htmlPage(`<input name="SAMLResponse" value="priv">`))
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	c, err := New(&cfg.IDPAccount{}, "Privileged")
	require.NoError(t, err)
	out, err := c.Authenticate(&creds.LoginDetails{URL: ts.URL})
	require.NoError(t, err)
	assert.Equal(t, "priv", out)
	assert.Contains(t, gotPath, "id=privacc")
}

func TestAuthenticate_UnsupportedMFA(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, htmlPage(`<script>getToContent('/x', 'y');</script>`))
	}))
	defer ts.Close()

	c, err := New(&cfg.IDPAccount{}, "Other")
	require.NoError(t, err)
	_, err = c.Authenticate(&creds.LoginDetails{URL: ts.URL})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "MFA option unsupported")
}

func TestAuthenticate_UnknownDocument(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, htmlPage(`<p>nothing here</p>`))
	}))
	defer ts.Close()

	c, err := New(&cfg.IDPAccount{}, "Auto")
	require.NoError(t, err)
	_, err = c.Authenticate(&creds.LoginDetails{URL: ts.URL})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown document type")
}

func TestAuthenticate_RequestError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	addr := ts.URL
	ts.Close()

	c, err := New(&cfg.IDPAccount{}, "Auto")
	require.NoError(t, err)
	_, err = c.Authenticate(&creds.LoginDetails{URL: addr})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Failed to perform http request")
}

func TestAuthenticate_BadURL(t *testing.T) {
	c, err := New(&cfg.IDPAccount{}, "Auto")
	require.NoError(t, err)
	_, err = c.Authenticate(&creds.LoginDetails{URL: "http://bad host"})
	require.Error(t, err)
}

func TestBuildGetToContentRequest(t *testing.T) {
	req, err := buildGetToContentRequest("http://example.com/a")
	require.NoError(t, err)
	assert.Equal(t, "GET", req.Method)
	_, err = buildGetToContentRequest("http://bad host")
	require.Error(t, err)
}
