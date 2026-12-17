package f5apm

import (
	"encoding/base64"
	"errors"
	"fmt"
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

const loginHTML = `<html><body><form>
<input name="username"><input name="password" type="password">
<input type="hidden" name="vhost" value="standard"><input type="submit">
</form></body></html>`

const mfaHTML = `<html><body><form>
<input type="hidden" name="mfa_retry" id="mfa_retry" value="">
<select name="mfamethod"><option value="push">push</option><option value="token">token</option></select>
<input name="mfatoken">
</form></body></html>`

func setMockPrompter(t *testing.T) *mocks.Prompter {
	t.Helper()
	orig := prompter.ActivePrompter
	pr := &mocks.Prompter{}
	prompter.SetPrompter(pr)
	t.Cleanup(func() { prompter.SetPrompter(orig) })
	return pr
}

type idp struct {
	mu        sync.Mutex
	posts     []url.Values
	cookies   []string
	mfa       bool
	assertion string
	rawQuery  string
}

func (i *idp) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, loginHTML)
	})
	mux.HandleFunc("/my.policy", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		i.mu.Lock()
		defer i.mu.Unlock()
		i.posts = append(i.posts, r.PostForm)
		if c, err := r.Cookie("f5cid00"); err == nil {
			i.cookies = append(i.cookies, c.Value)
		}
		if i.mfa && len(i.posts) == 1 {
			_, _ = fmt.Fprint(w, mfaHTML)
			return
		}
		_, _ = fmt.Fprint(w, "<html></html>")
	})
	mux.HandleFunc("/saml/idp/res", func(w http.ResponseWriter, r *http.Request) {
		i.rawQuery = r.URL.RawQuery
		_, _ = fmt.Fprintf(w, `<html><body><form><input name="SAMLResponse" value="%s"><input name="other" value="x"></form></body></html>`, i.assertion)
	})
	return mux
}

func newClient(t *testing.T, policy string) *Client {
	t.Helper()
	c, err := New(&cfg.IDPAccount{ResourceID: policy, SkipVerify: true})
	require.NoError(t, err)
	return c
}

func TestAuthenticate_NoMFA(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString([]byte("<saml/>"))
	p := &idp{assertion: enc}
	ts := httptest.NewServer(p.handler())
	defer ts.Close()

	out, err := newClient(t, "/Common/policy").Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.NoError(t, err)
	assert.Equal(t, enc, out)
	require.Len(t, p.posts, 1)
	assert.Equal(t, "u", p.posts[0].Get("username"))
	assert.Equal(t, "p", p.posts[0].Get("password"))
	assert.Equal(t, "standard", p.posts[0].Get("vhost"))
	assert.Equal(t, "id=/Common/policy", p.rawQuery)
}

func TestAuthenticate_MFAToken(t *testing.T) {
	pr := setMockPrompter(t)
	pr.Mock.On("ChooseWithDefault", "MFA Method", "push", []string{"push", "token"}).Return("token", nil)
	pr.Mock.On("RequestSecurityCode", "000000").Return("123456")

	enc := base64.StdEncoding.EncodeToString([]byte("<saml/>"))
	p := &idp{assertion: enc, mfa: true}
	ts := httptest.NewServer(p.handler())
	defer ts.Close()

	out, err := newClient(t, "pol").Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.NoError(t, err)
	assert.Equal(t, enc, out)
	require.Len(t, p.posts, 2)
	assert.Equal(t, "123456", p.posts[1].Get("mfatoken"))
	assert.Equal(t, "token", p.posts[1].Get("mfamethod"))
	assert.Equal(t, []string{"token"}, p.cookies)
	pr.Mock.AssertExpectations(t)
}

func TestAuthenticate_MFAPush(t *testing.T) {
	pr := setMockPrompter(t)
	pr.Mock.On("ChooseWithDefault", "MFA Method", "push", []string{"push", "token"}).Return("push", nil)

	enc := base64.StdEncoding.EncodeToString([]byte("<saml/>"))
	p := &idp{assertion: enc, mfa: true}
	ts := httptest.NewServer(p.handler())
	defer ts.Close()

	_, err := newClient(t, "pol").Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.NoError(t, err)
	require.Len(t, p.posts, 2)
	assert.Equal(t, "", p.posts[1].Get("mfatoken"))
	assert.Equal(t, "push", p.posts[1].Get("mfamethod"))
}

func TestAuthenticate_MFAChooseError(t *testing.T) {
	pr := setMockPrompter(t)
	pr.Mock.On("ChooseWithDefault", "MFA Method", "push", []string{"push", "token"}).Return("", errors.New("cancelled"))

	p := &idp{mfa: true}
	ts := httptest.NewServer(p.handler())
	defer ts.Close()

	_, err := newClient(t, "pol").Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Error selecting MFA method")
}

func TestAuthenticate_BadBase64Assertion(t *testing.T) {
	p := &idp{assertion: "!!not-base64!!"}
	ts := httptest.NewServer(p.handler())
	defer ts.Close()

	_, err := newClient(t, "pol").Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Error decoding saml assertion")
}

func TestAuthenticate_UnreachableIDP(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	addr := ts.URL
	ts.Close()

	_, err := newClient(t, "pol").Authenticate(&creds.LoginDetails{URL: addr})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Error getting login form")
}

func TestAuthenticate_PostFails(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			hj, ok := w.(http.Hijacker)
			require.True(t, ok)
			conn, _, err := hj.Hijack()
			require.NoError(t, err)
			_ = conn.Close()
			return
		}
		_, _ = fmt.Fprint(w, loginHTML)
	}))
	defer ts.Close()

	_, err := newClient(t, "pol").Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Error submitting login form")
}

func TestAuthenticate_SAMLFetchFails(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/saml") {
			hj, _ := w.(http.Hijacker)
			conn, _, _ := hj.Hijack()
			_ = conn.Close()
			return
		}
		_, _ = fmt.Fprint(w, loginHTML)
	}))
	defer ts.Close()

	_, err := newClient(t, "pol").Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Error getting saml assertion")
}

func TestBadURLs(t *testing.T) {
	c := newClient(t, "pol")
	ld := &creds.LoginDetails{URL: "http://bad host"}
	_, err := c.getLoginForm(ld)
	require.Error(t, err)
	_, err = c.postLoginForm(ld, url.Values{})
	require.Error(t, err)
	_, err = c.getSAMLAssertion(ld)
	require.Error(t, err)
}

func TestDebugAuthForm(t *testing.T) {
	debugAuthForm(url.Values{"password": {"secret"}, "username": {"u"}})
}
