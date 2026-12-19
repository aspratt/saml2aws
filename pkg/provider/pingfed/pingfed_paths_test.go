package pingfed

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/mocks"
	"github.com/versent/saml2aws/v2/pkg/cfg"
	"github.com/versent/saml2aws/v2/pkg/creds"
	"github.com/versent/saml2aws/v2/pkg/prompter"
)

func newFlowIDP(urn string) *cfg.IDPAccount {
	return &cfg.IDPAccount{SkipVerify: true, AmazonWebservicesURN: urn}
}

const emptyPage = `<html><body><p>nothing here</p></body></html>`

const deviceFormPage = `<html><body><form name="device-form" action="/select" method="post">
<input type="hidden" name="deviceId" value=""/>
<ul class="device-list">
<li data-id="d1"><a><div class="device-name">Phone</div></a></li>
<li data-id="d2"><button><div class="device-name">Laptop</div></button></li>
</ul></form></body></html>`

func usePrompter(t *testing.T) *mocks.Prompter {
	t.Helper()
	prev := prompter.ActivePrompter
	pr := &mocks.Prompter{}
	prompter.SetPrompter(pr)
	t.Cleanup(func() { prompter.SetPrompter(prev) })
	return pr
}

// flowServer serves pages by path and records every request path in order.
func flowServer(t *testing.T, pages map[string]string) (*httptest.Server, *[]string) {
	t.Helper()
	var seen []string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		body, ok := pages[r.URL.Path]
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		_, _ = fmt.Fprint(w, body)
	}))
	t.Cleanup(ts.Close)
	return ts, &seen
}

func TestHandlersRequireForm(t *testing.T) {
	doc := mustDoc(t, []byte(emptyPage))
	ac := &Client{}
	ctx := ctxWithLogin(&creds.LoginDetails{})
	u := &url.URL{Scheme: "https", Host: "h"}

	handlers := map[string]func() error{
		"login":         func() error { _, _, err := ac.handleLogin(ctx, doc, u); return err },
		"first":         func() error { _, _, err := ac.handleFirst(ctx, doc, u); return err },
		"checkwebauthn": func() error { _, _, err := ac.handleCheckWebAuthn(ctx, doc, u); return err },
		"otp":           func() error { _, _, err := newOTPClient(t).handleOTP(ctx, doc, u); return err },
		"swipe":         func() error { _, _, err := ac.handleSwipe(ctx, doc, u); return err },
		"redirect":      func() error { _, _, err := ac.handleFormRedirect(ctx, doc, u); return err },
		"webauthn":      func() error { _, _, err := ac.handleWebAuthn(ctx, doc, u); return err },
	}
	for name, h := range handlers {
		err := h()
		require.Error(t, err, name)
		require.Contains(t, err.Error(), "could not find form", name)
	}

	pr := usePrompter(t)
	pr.On("Choose", mock.Anything, mock.Anything).Return(0)
	_, _, err := ac.handleFormSelectDevice(ctx, doc, u)
	require.Error(t, err)
}

func TestHandlersRequireLoginContext(t *testing.T) {
	doc := mustDoc(t, []byte(emptyPage))
	ac := &Client{}
	u := &url.URL{Scheme: "https", Host: "h"}

	_, _, err := ac.handleLogin(context.Background(), doc, u)
	require.EqualError(t, err, "no context value for 'login'")
	_, _, err = ac.handleFirst(context.Background(), doc, u)
	require.EqualError(t, err, "no context value for 'login'")
	_, _, err = ac.handleRefresh(context.Background(), doc, u)
	require.EqualError(t, err, "no context value for login")
}

func TestHandleCheckWebAuthn(t *testing.T) {
	doc := mustDoc(t, []byte(`<form action="https://h/next"><input name="isWebAuthnSupportedByBrowser" value="true"/></form>`))
	_, req, err := (&Client{}).handleCheckWebAuthn(context.Background(), doc, &url.URL{})
	require.Nil(t, err)
	require.Equal(t, "https://h/next", req.URL.String())
	require.Contains(t, readBody(t, req), "isWebAuthnSupportedByBrowser=false")
}

func TestHandleRefresh(t *testing.T) {
	ac := &Client{idpAccount: newFlowIDP("urn:test")}
	ctx := ctxWithLogin(&creds.LoginDetails{URL: "https://idp.example"})
	_, req, err := ac.handleRefresh(ctx, mustDoc(t, []byte(emptyPage)), &url.URL{})
	require.Nil(t, err)
	require.Equal(t, http.MethodGet, req.Method)
	require.Equal(t, "https://idp.example/idp/startSSO.ping?PartnerSpId=urn:test", req.URL.String())

	// an unparsable base URL cannot produce a request
	ctx = ctxWithLogin(&creds.LoginDetails{URL: "http://bad host"})
	_, _, err = ac.handleRefresh(ctx, mustDoc(t, []byte(emptyPage)), &url.URL{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "error building request")
}

func TestFindDeviceMapAndBaseURL(t *testing.T) {
	m := findDeviceMap(mustDoc(t, []byte(deviceFormPage)))
	require.Equal(t, map[string]string{"Phone": "d1", "Laptop": "d2"}, m)
	require.Empty(t, findDeviceMap(mustDoc(t, []byte(emptyPage))))

	require.Equal(t, "https://host.example", makeBaseURL(&url.URL{Scheme: "https", Host: "host.example:8443", Path: "/x"}))
}

func TestHandleFormSelectDevice(t *testing.T) {
	pr := usePrompter(t)
	pr.On("Choose", "Select which MFA Device to use", mock.MatchedBy(func(opts []string) bool { return len(opts) == 2 })).
		Return(func(_ string, opts []string) int {
			for i, o := range opts {
				if o == "Laptop" {
					return i
				}
			}
			return -1
		})

	doc := mustDoc(t, []byte(deviceFormPage))
	reqURL := &url.URL{Scheme: "https", Host: "authn.example:8443", Path: "/pick"}
	_, req, err := (&Client{}).handleFormSelectDevice(context.Background(), doc, reqURL)
	require.Nil(t, err)
	require.Equal(t, "https://authn.example/select", req.URL.String())
	require.Contains(t, readBody(t, req), "deviceId=d2")
}

func TestDocIsFormRedirectToTargetDefault(t *testing.T) {
	doc := mustDoc(t, []byte(`<form action="https://signin.aws.amazon.com/saml"></form>`))
	require.True(t, docIsFormRedirectToTarget(doc, ""))
	require.False(t, docIsFormRedirectToTarget(doc, "https://other.example/saml"))
}

func TestAuthenticateRefreshThenSAML(t *testing.T) {
	var ts *httptest.Server
	var seen *[]string
	ts, seen = flowServer(t, map[string]string{})
	// replace handler with one that serves refresh first, then the target page
	hits := 0
	ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seen = append(*seen, r.URL.Path)
		hits++
		if hits == 1 {
			_, _ = fmt.Fprint(w, `<html><head><meta http-equiv="refresh" content="0"/></head></html>`)
			return
		}
		_, _ = fmt.Fprint(w, samlTargetPage(ts.URL))
	})

	got, err := newFlowClient(t, ts).Authenticate(&creds.LoginDetails{URL: ts.URL})
	require.Nil(t, err)
	require.Equal(t, base64.StdEncoding.EncodeToString([]byte(flowSAMLResponse)), got)
	require.Equal(t, []string{"/idp/startSSO.ping", "/idp/startSSO.ping"}, *seen)
}

func TestAuthenticateFormPagesThenSAML(t *testing.T) {
	var ts *httptest.Server
	pages := map[string]func() string{
		"/idp/startSSO.ping": func() string {
			return `<form action="` + ts.URL + `/req" method="post"><input type="hidden" name="SAMLRequest" value="abc"/></form>`
		},
		"/req": func() string {
			return `<form action="` + ts.URL + `/resume" method="post"><input type="hidden" name="RelayState" value="rs"/></form>`
		},
		"/resume": func() string {
			return `<form action="` + ts.URL + `/redir" method="post"><input type="hidden" name="ppm_request" value="p"/></form>`
		},
		"/redir": func() string {
			return `<form action="` + ts.URL + `/check" method="post"><input type="hidden" name="isWebAuthnSupportedByBrowser" value="true"/></form>`
		},
		"/check": func() string { return `<form id="form1" action="` + ts.URL + `/post" method="post"></form>` },
		"/post":  func() string { return samlTargetPage(ts.URL) },
	}
	var seen []string
	ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path)
		p, ok := pages[r.URL.Path]
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		_, _ = fmt.Fprint(w, p())
	}))
	defer ts.Close()

	got, err := newFlowClient(t, ts).Authenticate(&creds.LoginDetails{URL: ts.URL})
	require.Nil(t, err)
	require.Equal(t, base64.StdEncoding.EncodeToString([]byte(flowSAMLResponse)), got)
	require.Equal(t, []string{"/idp/startSSO.ping", "/req", "/resume", "/redir", "/check", "/post"}, seen)
}

func TestAuthenticateSelectDevice(t *testing.T) {
	pr := usePrompter(t)
	pr.On("Choose", mock.Anything, mock.Anything).Return(func(_ string, opts []string) int {
		for i, o := range opts {
			if o == "Phone" {
				return i
			}
		}
		return 0
	})

	var ts *httptest.Server
	posted := make(chan string, 1)
	ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/idp/startSSO.ping":
			_, _ = fmt.Fprint(w, strings.Replace(deviceFormPage, `action="/select"`, `action="`+ts.URL+`/select"`, 1))
		case "/select":
			_ = r.ParseForm()
			posted <- r.PostForm.Get("deviceId")
			_, _ = fmt.Fprint(w, samlTargetPage(ts.URL))
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer ts.Close()

	_, err := newFlowClient(t, ts).Authenticate(&creds.LoginDetails{URL: ts.URL})
	require.Nil(t, err)
	require.Equal(t, "d1", <-posted)
}

func TestAuthenticateErrorPaths(t *testing.T) {
	t.Run("unknown document", func(t *testing.T) {
		ts, _ := flowServer(t, map[string]string{"/idp/startSSO.ping": emptyPage})
		_, err := newFlowClient(t, ts).Authenticate(&creds.LoginDetails{URL: ts.URL})
		require.EqualError(t, err, "Unknown document type")
	})

	t.Run("error banner on unclaimed page", func(t *testing.T) {
		ts, _ := flowServer(t, map[string]string{"/idp/startSSO.ping": `<div class="ping-error">Session expired</div>`})
		_, err := newFlowClient(t, ts).Authenticate(&creds.LoginDetails{URL: ts.URL})
		require.EqualError(t, err, "Session expired")
	})

	t.Run("bad base64 saml response", func(t *testing.T) {
		var ts *httptest.Server
		ts, _ = flowServer(t, nil)
		ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, `<form action="%s/saml"><input name="SAMLResponse" value="!!notbase64"/></form>`, ts.URL)
		})
		_, err := newFlowClient(t, ts).Authenticate(&creds.LoginDetails{URL: ts.URL})
		require.Error(t, err)
		require.Contains(t, err.Error(), "failed to decode saml-response")
	})

	t.Run("handler error stops the flow", func(t *testing.T) {
		// a SAML request page whose form has no action cannot be submitted
		ts, _ := flowServer(t, map[string]string{"/idp/startSSO.ping": `<input name="SAMLRequest" value="x"/>`})
		_, err := newFlowClient(t, ts).Authenticate(&creds.LoginDetails{URL: ts.URL})
		require.Error(t, err)
		require.Contains(t, err.Error(), "error extracting redirect form")
	})

	t.Run("request failure", func(t *testing.T) {
		ts, _ := flowServer(t, nil)
		ac := newFlowClient(t, ts)
		base := ts.URL
		ts.Close()
		_, err := ac.Authenticate(&creds.LoginDetails{URL: base})
		require.Error(t, err)
		require.Contains(t, err.Error(), "error following")
	})

	t.Run("bad start url", func(t *testing.T) {
		ac := newFlowClient(t, httptest.NewUnstartedServer(nil))
		_, err := ac.Authenticate(&creds.LoginDetails{URL: "http://bad host"})
		require.Error(t, err)
		require.Contains(t, err.Error(), "error building request")
	})
}

func TestNewBuildsClient(t *testing.T) {
	ac, err := New(newFlowIDP("urn:x"))
	require.Nil(t, err)
	require.NotNil(t, ac.client)
}
