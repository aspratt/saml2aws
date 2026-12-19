package pingone

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/require"

	"github.com/versent/saml2aws/v2/mocks"
	"github.com/versent/saml2aws/v2/pkg/cfg"
	"github.com/versent/saml2aws/v2/pkg/creds"
	"github.com/versent/saml2aws/v2/pkg/prompter"
)

const flowSAML = "<samlp:Response/>"

func flowEncoded() string {
	return base64.StdEncoding.EncodeToString([]byte(flowSAML))
}

func flowDoc(t *testing.T, html string) *goquery.Document {
	t.Helper()
	doc, err := goquery.NewDocumentFromReader(bytes.NewReader([]byte(html)))
	require.Nil(t, err)
	return doc
}

func flowCtx() context.Context {
	return context.WithValue(context.Background(), ctxKey("login"), &creds.LoginDetails{
		URL: "https://idp.example.test/start", Username: "user", Password: "pass",
	})
}

func flowRes(raw string) *http.Response {
	u, _ := url.Parse(raw)
	return &http.Response{Request: &http.Request{URL: u}}
}

func setMockPrompter(t *testing.T) *mocks.Prompter {
	t.Helper()
	pr := &mocks.Prompter{}
	prompter.SetPrompter(pr)
	t.Cleanup(func() { prompter.SetPrompter(&mocks.Prompter{}) })
	return pr
}

// flowServer serves the given pages by path and records posted forms.
type flowServer struct {
	*httptest.Server
	mu    sync.Mutex
	posts map[string]url.Values
	hits  map[string]int
}

func newFlowServer(t *testing.T, pages func(s *flowServer, path string, n int) (string, bool)) *flowServer {
	t.Helper()
	s := &flowServer{posts: map[string]url.Values{}, hits: map[string]int{}}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits[r.URL.Path]++
		n := s.hits[r.URL.Path]
		if r.Method == http.MethodPost && r.ParseForm() == nil {
			s.posts[r.URL.Path] = r.PostForm
		}
		s.mu.Unlock()
		body, ok := pages(s, r.URL.Path, n)
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		_, _ = fmt.Fprint(w, body)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *flowServer) post(path string) url.Values {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.posts[path]
}

func (s *flowServer) samlPage() string {
	return fmt.Sprintf(`<html><body><form method="post" action="%s/saml"><input type="hidden" name="SAMLResponse" value="%s"/></form></body></html>`, s.URL, flowEncoded())
}

func newFlowClient(t *testing.T, s *flowServer) *Client {
	t.Helper()
	ac, err := New(&cfg.IDPAccount{SkipVerify: true, TargetURL: s.URL + "/saml"})
	require.Nil(t, err)
	return ac
}

func TestAuthenticateFullMFAFlow(t *testing.T) {
	pr := setMockPrompter(t)
	pr.Mock.On("Choose", "Select which MFA Device to use", []string{"Phone"}).Return(0)
	pr.Mock.On("StringRequired", "Enter passcode").Return("123456")

	s := newFlowServer(t, func(s *flowServer, path string, _ int) (string, bool) {
		switch path {
		case "/start":
			return fmt.Sprintf(`<form method="post" action="%s/saml-request"><input name="SAMLRequest" value="req"/></form>`, s.URL), true
		case "/saml-request":
			return fmt.Sprintf(`<form method="post" action="%s/resume"><input name="RelayState" value="rs"/></form>`, s.URL), true
		case "/resume":
			return fmt.Sprintf(`<form method="post" action="%s/login"><input name="pf.username"/><input name="pf.pass" type="password"/></form>`, s.URL), true
		case "/login":
			return fmt.Sprintf(`<form method="post" action="%s/webauthn"><input name="isWebAuthnSupportedByBrowser" value="true"/></form>`, s.URL), true
		case "/webauthn":
			return fmt.Sprintf(`<form name="device-form" method="post" action="%s/device"><input name="deviceId" value=""/></form><ul class="device-list"><li data-id="d-1"><a><div class="device-name">Phone</div></a></li></ul>`, s.URL), true
		case "/device":
			return fmt.Sprintf(`<form id="otp-form" method="post" action="%s/otp"><input name="otp" value=""/></form>`, s.URL), true
		case "/otp":
			return fmt.Sprintf(`<form method="post" action="%s/ppm"><input name="ppm_request" value="x"/></form>`, s.URL), true
		case "/ppm":
			return fmt.Sprintf(`<form id="device-profile-form" method="post" action="%s/profile"><input name="flowId" value="f"/></form>`, s.URL), true
		case "/profile":
			return s.samlPage(), true
		}
		return "", false
	})

	ac := newFlowClient(t, s)
	got, err := ac.Authenticate(&creds.LoginDetails{URL: s.URL + "/start", Username: "alice", Password: "secret"})
	require.Nil(t, err)
	require.Equal(t, flowEncoded(), got)

	require.Equal(t, "alice", s.post("/login").Get("pf.username"))
	require.Equal(t, "secret", s.post("/login").Get("pf.pass"))
	require.Equal(t, "false", s.post("/webauthn").Get("isWebAuthnSupportedByBrowser"))
	require.Equal(t, "d-1", s.post("/device").Get("deviceId"))
	require.Equal(t, "123456", s.post("/otp").Get("otp"))
	require.Equal(t, "f", s.post("/profile").Get("flowId"))
	pr.AssertExpectations(t)
}

func TestAuthenticateRefreshRestartsFlow(t *testing.T) {
	s := newFlowServer(t, func(s *flowServer, path string, n int) (string, bool) {
		if path != "/start" {
			return "", false
		}
		if n == 1 {
			return `<html><head><meta http-equiv="refresh" content="0"/></head></html>`, true
		}
		return s.samlPage(), true
	})
	ac := newFlowClient(t, s)
	got, err := ac.Authenticate(&creds.LoginDetails{URL: s.URL + "/start"})
	require.Nil(t, err)
	require.Equal(t, flowEncoded(), got)
	require.Equal(t, 2, s.hits["/start"])
}

func TestAuthenticateSwipeFlow(t *testing.T) {
	s := newFlowServer(t, func(s *flowServer, path string, n int) (string, bool) {
		switch path {
		case "/start":
			return fmt.Sprintf(`<form id="form1" method="post" action="%[1]s/status"><input name="a" value="b"/></form><form id="reponseView" method="post" action="%[1]s/final"><input name="r" value="1"/></form>`, s.URL), true
		case "/status":
			if n == 1 {
				return `{"status":"ASYNC_AUTH_WAIT"}`, true
			}
			return `{"status":"OK"}`, true
		case "/final":
			return s.samlPage(), true
		}
		return "", false
	})
	ac := newFlowClient(t, s)
	got, err := ac.Authenticate(&creds.LoginDetails{URL: s.URL + "/start"})
	require.Nil(t, err)
	require.Equal(t, flowEncoded(), got)
	require.Equal(t, 2, s.hits["/status"])
	require.Equal(t, "1", s.post("/final").Get("r"))
}

func TestAuthenticateErrors(t *testing.T) {
	s := newFlowServer(t, func(s *flowServer, path string, n int) (string, bool) {
		switch path {
		case "/unknown":
			return `<html><body><p>nothing here</p></body></html>`, true
		case "/badsaml":
			return fmt.Sprintf(`<form action="%s/saml"><input name="SAMLResponse" value="!!notbase64!!"/></form>`, s.URL), true
		case "/noform":
			return `<html><body><input name="pf.pass"/></body></html>`, true
		case "/nowebauthn":
			return `<html><body><input name="isWebAuthnSupportedByBrowser"/></body></html>`, true
		}
		return "", false
	})
	ac := newFlowClient(t, s)

	for _, tc := range []struct{ path, msg string }{
		{"/unknown", "Unknown document type"},
		{"/badsaml", "failed to decode saml-response"},
		{"/noform", "error extracting login form"},
		{"/nowebauthn", "error extracting login form"},
	} {
		_, err := ac.Authenticate(&creds.LoginDetails{URL: s.URL + tc.path})
		require.ErrorContains(t, err, tc.msg, tc.path)
	}

	_, err := ac.Authenticate(&creds.LoginDetails{URL: "://bad"})
	require.ErrorContains(t, err, "error building request")

	s.Close()
	_, err = ac.Authenticate(&creds.LoginDetails{URL: s.URL + "/start"})
	require.ErrorContains(t, err, "error following")
}

func TestAuthenticateTargetFormWithoutResponse(t *testing.T) {
	s := newFlowServer(t, func(s *flowServer, path string, n int) (string, bool) {
		return fmt.Sprintf(`<form action="%s/saml"><input name="other" value="x"/></form>`, s.URL), true
	})
	ac := newFlowClient(t, s)
	_, err := ac.Authenticate(&creds.LoginDetails{URL: s.URL + "/start"})
	require.ErrorContains(t, err, "Unknown document type")
}

func TestHandlersMissingLoginContext(t *testing.T) {
	ac := &Client{}
	doc := flowDoc(t, `<form action="/x"><input name="pf.pass"/></form>`)

	_, _, err := ac.handleLogin(context.Background(), doc, flowRes("https://idp.example.test/"))
	require.ErrorContains(t, err, "no context value for 'login'")

	_, _, err = ac.handleRefresh(context.Background(), doc, flowRes("https://idp.example.test/"))
	require.ErrorContains(t, err, "no context value for 'login'")

	ctx := context.WithValue(context.Background(), ctxKey("login"), &creds.LoginDetails{URL: "://bad"})
	_, _, err = ac.handleRefresh(ctx, doc, flowRes("https://idp.example.test/"))
	require.ErrorContains(t, err, "error building request")
}

func TestHandlersMissingForms(t *testing.T) {
	ac := &Client{}
	empty := flowDoc(t, `<html><body></body></html>`)
	res := flowRes("https://idp.example.test/")
	ctx := flowCtx()

	_, _, err := ac.handleLogin(ctx, empty, res)
	require.ErrorContains(t, err, "error extracting login form")
	_, _, err = ac.handleCheckWebAuthn(ctx, empty, res)
	require.ErrorContains(t, err, "error extracting login form")
	_, _, err = ac.handleOTP(ctx, empty, res)
	require.ErrorContains(t, err, "error extracting OTP form")
	_, _, err = ac.handleSwipe(ctx, empty, res)
	require.ErrorContains(t, err, "error extracting swipe status form")
	_, _, err = ac.handleFormRedirect(ctx, empty, res)
	require.ErrorContains(t, err, "error extracting redirect form")
	_, _, err = ac.handleFormDeviceProfiling(ctx, empty, res)
	require.ErrorContains(t, err, "error extracting redirect form")

	pr := setMockPrompter(t)
	// the device prompt runs before the form lookup, so a device must be present
	withDevice := flowDoc(t, `<ul class="device-list"><li data-id="1"><button><div class="device-name">Key</div></button></li></ul>`)
	pr.Mock.On("Choose", "Select which MFA Device to use", []string{"Key"}).Return(0)
	_, _, err = ac.handleFormSelectDevice(ctx, withDevice, res)
	require.ErrorContains(t, err, "error extracting select device form")
}

func TestHandlersBadFormURLs(t *testing.T) {
	ac := &Client{}
	res := flowRes("https://idp.example.test/")
	ctx := flowCtx()

	_, _, err := ac.handleLogin(ctx, flowDoc(t, `<form action="%zz"><input name="pf.pass"/></form>`), res)
	require.Error(t, err)

	_, _, err = ac.handleFormDeviceProfiling(ctx, flowDoc(t, `<form action="%zz"></form>`), res)
	require.Error(t, err)

	pr := setMockPrompter(t)
	pr.Mock.On("Choose", "Select which MFA Device to use", []string{"Key"}).Return(0)
	doc := flowDoc(t, `<form name="device-form" action="%zz"></form><ul class="device-list"><li data-id="1"><a><div class="device-name">Key</div></a></li></ul>`)
	_, _, err = ac.handleFormSelectDevice(ctx, doc, res)
	require.Error(t, err)
}

func TestHandleOTPPromptsAndBuildsRequest(t *testing.T) {
	pr := setMockPrompter(t)
	pr.Mock.On("StringRequired", "Enter passcode").Return("654321")

	ac := &Client{}
	doc := flowDoc(t, `<form id="otp-form" method="post" action="https://idp.example.test/otp"><input name="otp" value=""/><input name="k" value="v"/></form>`)
	_, req, err := ac.handleOTP(flowCtx(), doc, flowRes("https://idp.example.test/"))
	require.Nil(t, err)
	require.Equal(t, "https://idp.example.test/otp", req.URL.String())
	require.Equal(t, http.MethodPost, req.Method)
	require.NoError(t, req.ParseForm())
	require.Equal(t, "654321", req.PostForm.Get("otp"))
	require.Equal(t, "v", req.PostForm.Get("k"))
}

func TestHandleSwipeMissingResponseForm(t *testing.T) {
	s := newFlowServer(t, func(s *flowServer, path string, n int) (string, bool) {
		return `{"status":"TIMEOUT"}`, true
	})
	ac := newFlowClient(t, s)
	doc := flowDoc(t, fmt.Sprintf(`<form id="form1" action="%s/status"><input name="a" value="b"/></form>`, s.URL))
	_, _, err := ac.handleSwipe(flowCtx(), doc, flowRes(s.URL))
	require.ErrorContains(t, err, "error extracting swipe response form")
}

func TestDocDetectors(t *testing.T) {
	require.True(t, docIsLogin(flowDoc(t, `<input name="pf.pass"/>`)))
	require.False(t, docIsLogin(flowDoc(t, `<p/>`)))
	require.True(t, docIsOTP(flowDoc(t, `<form id="otp-form"></form>`)))
	require.True(t, docIsCheckWebAuthn(flowDoc(t, `<input name="isWebAuthnSupportedByBrowser"/>`)))
	require.True(t, docIsSwipe(flowDoc(t, `<form id="form1"></form><form id="reponseView"></form>`)))
	require.False(t, docIsSwipe(flowDoc(t, `<form id="form1"></form>`)))
	require.True(t, docIsFormRedirect(flowDoc(t, `<input name="ppm_request"/>`)))
	require.True(t, docIsFormRedirect(flowDoc(t, `<form action="https://authenticator.pingone.com/pingid/ppm/auth"></form>`)))
	require.True(t, docIsFormSamlRequest(flowDoc(t, `<input name="SAMLRequest"/>`)))
	require.True(t, docIsFormResume(flowDoc(t, `<input name="RelayState"/>`)))
	require.True(t, docIsFormResume(flowDoc(t, `<input name="Resume"/>`)))
	require.True(t, docIsRefresh(flowDoc(t, `<meta http-equiv="refresh" content="1"/>`)))

	// empty target falls back to the AWS sign-in endpoint
	aws := flowDoc(t, `<form action="https://signin.aws.amazon.com/saml"></form>`)
	require.True(t, docIsFormRedirectToTarget(aws, ""))
	require.False(t, docIsFormRedirectToTarget(aws, "https://other.example.test/saml"))

	v, ok := extractSAMLResponse(flowDoc(t, `<input name="SAMLResponse" value="abc"/>`))
	require.True(t, ok)
	require.Equal(t, "abc", v)
	_, ok = extractSAMLResponse(flowDoc(t, `<p/>`))
	require.False(t, ok)
}

func TestMakeAbsoluteURLErrors(t *testing.T) {
	_, err := makeAbsoluteURL("/path", "://bad")
	require.Error(t, err)
	_, err = makeAbsoluteURL("%zz", "https://idp.example.test")
	require.Error(t, err)
}

func TestNewBuildsClientWithValidator(t *testing.T) {
	ac, err := New(&cfg.IDPAccount{SkipVerify: true})
	require.Nil(t, err)
	require.NotNil(t, ac.client.CheckResponseStatus)
	require.Equal(t, "https://idp.example.test", makeBaseURL(flowRes("https://idp.example.test:8443/x").Request.URL))
}
