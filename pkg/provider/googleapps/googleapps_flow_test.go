package googleapps

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/PuerkitoBio/goquery"
	u2fhost "github.com/marshallbrekka/go-u2fhost"
	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/mocks"
	"github.com/versent/saml2aws/v2/pkg/cfg"
	"github.com/versent/saml2aws/v2/pkg/creds"
	"github.com/versent/saml2aws/v2/pkg/prompter"
	"github.com/versent/saml2aws/v2/pkg/provider"
)

const (
	samlPage     = `<html><body><input name="SAMLResponse" value="saml-ok"></body></html>`
	totpHeading  = `<h1>2-Step Verification</h1>`
	entryHeading = `<h2>To sign in to your Google Account, choose a task from the list below.</h2>`
)

// flowServer is a scripted stand-in for the Google sign-in pages.
type flowServer struct {
	*httptest.Server
	mu    sync.Mutex
	forms map[string][]url.Values
	hits  map[string]int
}

func (f *flowServer) form(path string) url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.forms[path]) == 0 {
		return nil
	}
	return f.forms[path][len(f.forms[path])-1]
}

func (f *flowServer) count(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[path]
}

func newFlowServer(t *testing.T, routes map[string]http.HandlerFunc) *flowServer {
	t.Helper()
	fs := &flowServer{forms: map[string][]url.Values{}, hits: map[string]int{}}
	mux := http.NewServeMux()
	for p, h := range routes {
		p, h := p, h
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			fs.mu.Lock()
			fs.hits[p]++
			fs.forms[p] = append(fs.forms[p], r.PostForm)
			fs.mu.Unlock()
			h(w, r)
		})
	}
	fs.Server = httptest.NewServer(mux)
	t.Cleanup(fs.Close)
	return fs
}

func page(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "<html><body>"+body+"</body></html>")
	}
}

func loginForm(action string) string {
	return `<form id="gaia_loginform" action="` + action + `"><input name="k" value="v"></form>`
}

func challengeForm(action string) string {
	return `<form id="challenge" action="` + action + `"><input name="id-challenge" value="nonce"><input name="c" value="1"></form>`
}

// signInRoutes returns the shared first three steps of the sign-in flow;
// the password step answers with the supplied page.
func signInRoutes(afterPassword string, extra map[string]http.HandlerFunc) map[string]http.HandlerFunc {
	routes := map[string]http.HandlerFunc{
		"/start":      page(loginForm("/identifier")),
		"/identifier": page(loginForm("/password")),
		"/password":   page(afterPassword),
	}
	for k, v := range extra {
		routes[k] = v
	}
	return routes
}

func newTestClient(rt http.RoundTripper) *Client {
	opts := &provider.HTTPClientOptions{IsWithRetries: false}
	return &Client{client: &provider.HTTPClient{Client: http.Client{Transport: rt}, Options: opts}}
}

func details(fs *flowServer) *creds.LoginDetails {
	return &creds.LoginDetails{URL: fs.URL + "/start?x=1", Username: "user@example.com", Password: "pw"}
}

func installPrompter(t *testing.T) *mocks.Prompter {
	t.Helper()
	prev := prompter.ActivePrompter
	pr := &mocks.Prompter{}
	prompter.SetPrompter(pr)
	t.Cleanup(func() { prompter.SetPrompter(prev) })
	return pr
}

func replaceStdin(t *testing.T, content string) {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	_, err = w.WriteString(content)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	prev := os.Stdin
	os.Stdin = r
	t.Cleanup(func() {
		os.Stdin = prev
		_ = r.Close()
	})
}

// hostRewriter sends every request to the test server whatever its host.
type hostRewriter struct {
	target *url.URL
	fail   bool
}

func (h *hostRewriter) RoundTrip(req *http.Request) (*http.Response, error) {
	if h.fail && req.URL.Host == "content.googleapis.com" {
		return nil, errors.New("simulated network failure")
	}
	clone := req.Clone(req.Context())
	if req.URL.Host == "content.googleapis.com" {
		clone.URL.Scheme = h.target.Scheme
		clone.URL.Host = h.target.Host
		clone.Host = h.target.Host
	}
	return http.DefaultTransport.RoundTrip(clone)
}

func doc(t *testing.T, html string) *goquery.Document {
	t.Helper()
	d, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	require.NoError(t, err)
	d.Url = &url.URL{Scheme: "https", Host: "accounts.example.com", Path: "/p"}
	return d
}

func TestNewClient(t *testing.T) {
	c, err := New(&cfg.IDPAccount{SkipVerify: true})
	require.NoError(t, err)
	require.NotNil(t, c)
}

func TestAuthenticateNoChallenge(t *testing.T) {
	fs := newFlowServer(t, signInRoutes(samlPage, nil))
	got, err := newTestClient(nil).Authenticate(details(fs))
	require.NoError(t, err)
	require.Equal(t, "saml-ok", got)
	require.Equal(t, "user@example.com", fs.form("/identifier").Get("Email"))
	require.Equal(t, "pw", fs.form("/password").Get("Passwd"))
	require.Equal(t, "on", fs.form("/password").Get("TrustDevice"))
	require.Equal(t, "js_enabled", fs.form("/password").Get("bgresponse"))
}

func TestAuthenticateIdentifierFallback(t *testing.T) {
	routes := signInRoutes(samlPage, nil)
	routes["/identifier"] = func(w http.ResponseWriter, r *http.Request) {
		if r.PostForm.Get("Email") != "" {
			_, _ = io.WriteString(w, "<html><body>no form here</body></html>")
			return
		}
		page(loginForm("/password"))(w, r)
	}
	fs := newFlowServer(t, routes)
	got, err := newTestClient(nil).Authenticate(details(fs))
	require.NoError(t, err)
	require.Equal(t, "saml-ok", got)
	require.Equal(t, 2, fs.count("/identifier"))
	require.Equal(t, "user@example.com", fs.form("/identifier").Get("identifier"))
}

func TestAuthenticateTOTP(t *testing.T) {
	t.Run("token from login details", func(t *testing.T) {
		fs := newFlowServer(t, signInRoutes(
			`<h2>This extra step shows it’s really you trying to sign in</h2>`+challengeForm("/signin/challenge/totp/1"),
			map[string]http.HandlerFunc{"/signin/challenge/totp/1": page(samlPage)}))
		ld := details(fs)
		ld.MFAToken = "123456"
		got, err := newTestClient(nil).Authenticate(ld)
		require.NoError(t, err)
		require.Equal(t, "saml-ok", got)
		require.Equal(t, "123456", fs.form("/signin/challenge/totp/1").Get("Pin"))
		require.Equal(t, "on", fs.form("/signin/challenge/totp/1").Get("TrustDevice"))
	})

	t.Run("token from prompt", func(t *testing.T) {
		pr := installPrompter(t)
		pr.On("RequestSecurityCode", "000000").Return("654321")
		fs := newFlowServer(t, signInRoutes(
			`<h2>This extra step shows that it’s really you trying to sign in</h2>`+challengeForm("/signin/challenge/totp/1"),
			map[string]http.HandlerFunc{"/signin/challenge/totp/1": page(samlPage)}))
		got, err := newTestClient(nil).Authenticate(details(fs))
		require.NoError(t, err)
		require.Equal(t, "saml-ok", got)
		require.Equal(t, "654321", fs.form("/signin/challenge/totp/1").Get("Pin"))
		pr.AssertExpectations(t)
	})

	t.Run("japanese heading", func(t *testing.T) {
		fs := newFlowServer(t, signInRoutes(
			`<h1>2 段階認証プロセス</h1>`+challengeForm("/signin/challenge/totp/1"),
			map[string]http.HandlerFunc{"/signin/challenge/totp/1": page(samlPage)}))
		ld := details(fs)
		ld.MFAToken = "111111"
		got, err := newTestClient(nil).Authenticate(ld)
		require.NoError(t, err)
		require.Equal(t, "saml-ok", got)
	})
}

func TestAuthenticateSKOTPBackupCodeReachable(t *testing.T) {
	pr := installPrompter(t)
	pr.On("RequestSecurityCode", "000 000").Return("999888").Once()
	fs := newFlowServer(t, signInRoutes(
		totpHeading+challengeForm("/signin/challenge/skotp/1"),
		map[string]http.HandlerFunc{"/signin/challenge/skotp/1": page(samlPage)}))
	got, err := newTestClient(nil).Authenticate(details(fs))
	require.NoError(t, err)
	require.Equal(t, "saml-ok", got)
	require.Equal(t, "999888", fs.form("/signin/challenge/skotp/1").Get("Pin"))
	require.Equal(t, "on", fs.form("/signin/challenge/skotp/1").Get("TrustDevice"))
	pr.AssertExpectations(t)
}

func TestAuthenticateU2FWithoutKeyHandlesReturnsError(t *testing.T) {
	fs := newFlowServer(t, signInRoutes(
		totpHeading+challengeForm("/signin/challenge/sk/1"),
		nil))
	got, err := newTestClient(nil).Authenticate(details(fs))
	require.Empty(t, got)
	require.Error(t, err)
	require.Contains(t, err.Error(), "no U2F key handles")
}

func TestAuthenticateSMS(t *testing.T) {
	t.Run("send then enter code", func(t *testing.T) {
		pr := installPrompter(t)
		pr.On("StringRequired", "Enter SMS token: G-").Return("987654")
		fs := newFlowServer(t, signInRoutes(
			totpHeading+challengeForm("/signin/challenge/ipp/1")+`<button>Send text message</button>`,
			map[string]http.HandlerFunc{
				"/signin/challenge/ipp/1": func(w http.ResponseWriter, r *http.Request) {
					if r.PostForm.Get("Pin") != "" {
						page(samlPage)(w, r)
						return
					}
					page(challengeForm("/signin/challenge/ipp/2"))(w, r)
				},
				"/signin/challenge/ipp/2": page(samlPage),
			}))
		got, err := newTestClient(nil).Authenticate(details(fs))
		require.NoError(t, err)
		require.Equal(t, "saml-ok", got)
		require.Equal(t, "SMS", fs.form("/signin/challenge/ipp/1").Get("SendMethod"))
		require.Equal(t, "987654", fs.form("/signin/challenge/ipp/2").Get("Pin"))
	})

	t.Run("code already sent", func(t *testing.T) {
		pr := installPrompter(t)
		pr.On("StringRequired", "Enter SMS token: G-").Return("111222")
		fs := newFlowServer(t, signInRoutes(
			totpHeading+challengeForm("/signin/challenge/ipp/1"),
			map[string]http.HandlerFunc{"/signin/challenge/ipp/1": page(samlPage)}))
		got, err := newTestClient(nil).Authenticate(details(fs))
		require.NoError(t, err)
		require.Equal(t, "saml-ok", got)
		require.Equal(t, "111222", fs.form("/signin/challenge/ipp/1").Get("Pin"))
	})

	t.Run("send request page lacks a form", func(t *testing.T) {
		fs := newFlowServer(t, signInRoutes(
			totpHeading+challengeForm("/signin/challenge/ipp/1")+`<button>Send text message</button>`,
			map[string]http.HandlerFunc{"/signin/challenge/ipp/1": page("nothing")}))
		_, err := newTestClient(nil).Authenticate(details(fs))
		require.Error(t, err)
		require.Contains(t, err.Error(), "unable to extract challenge form")
	})
}

func TestAuthenticateDevicePush(t *testing.T) {
	t.Run("with number match", func(t *testing.T) {
		replaceStdin(t, "\n")
		fs := newFlowServer(t, signInRoutes(
			totpHeading+`<samp jsname="feLNVc">42</samp>`+challengeForm("/signin/challenge/dp/1"),
			map[string]http.HandlerFunc{"/signin/challenge/dp/1": page(samlPage)}))
		got, err := newTestClient(nil).Authenticate(details(fs))
		require.NoError(t, err)
		require.Equal(t, "saml-ok", got)
		require.Equal(t, "on", fs.form("/signin/challenge/dp/1").Get("TrustDevice"))
	})

	t.Run("without number match", func(t *testing.T) {
		replaceStdin(t, "\n")
		fs := newFlowServer(t, signInRoutes(
			totpHeading+challengeForm("/signin/challenge/dp/1"),
			map[string]http.HandlerFunc{"/signin/challenge/dp/1": page(samlPage)}))
		got, err := newTestClient(nil).Authenticate(details(fs))
		require.NoError(t, err)
		require.Equal(t, "saml-ok", got)
	})

	t.Run("stdin closed", func(t *testing.T) {
		replaceStdin(t, "")
		fs := newFlowServer(t, signInRoutes(
			totpHeading+challengeForm("/signin/challenge/dp/1"),
			map[string]http.HandlerFunc{"/signin/challenge/dp/1": page(samlPage)}))
		_, err := newTestClient(nil).Authenticate(details(fs))
		require.Error(t, err)
		require.Contains(t, err.Error(), "error reading new line")
	})
}

func TestAuthenticatePhonePrompt(t *testing.T) {
	body := totpHeading + `<div data-context="ctx" data-tx-id="tx-1" data-api-key="key-1" data-tx-lifetime="60"></div>` +
		challengeForm("/signin/challenge/az/1")

	t.Run("approved", func(t *testing.T) {
		fs := newFlowServer(t, signInRoutes(body, map[string]http.HandlerFunc{
			"/signin/challenge/az/1":        page(samlPage),
			"/cryptauth/v1/authzen/awaittx": page("{}"),
		}))
		target, err := url.Parse(fs.URL)
		require.NoError(t, err)
		got, err := newTestClient(&hostRewriter{target: target}).Authenticate(details(fs))
		require.NoError(t, err)
		require.Equal(t, "saml-ok", got)
		require.Equal(t, 1, fs.count("/cryptauth/v1/authzen/awaittx"))
	})

	t.Run("wait request fails", func(t *testing.T) {
		fs := newFlowServer(t, signInRoutes(body, map[string]http.HandlerFunc{
			"/signin/challenge/az/1": page(samlPage),
		}))
		target, err := url.Parse(fs.URL)
		require.NoError(t, err)
		_, err = newTestClient(&hostRewriter{target: target, fail: true}).Authenticate(details(fs))
		require.Error(t, err)
		require.Contains(t, err.Error(), "unable to extract post wait tx form")
	})
}

func TestAuthenticateU2FNoDevice(t *testing.T) {
	body := totpHeading +
		`<div jsname="C0oDBd" data-challenge-ui='{"k":[["{\"appid\":\"https://app.example.com\"}","dGVzdA==","bm9uY2U="]]}'></div>` +
		challengeForm("/signin/challenge/sk/1")
	fs := newFlowServer(t, signInRoutes(body, nil))
	_, err := newTestClient(nil).Authenticate(details(fs))
	require.Error(t, err)
	// With no security key attached the client cannot be built.
	require.Contains(t, err.Error(), "Failed to prompt for second factor")
}

func TestAuthenticateSkipToAlternateChallenge(t *testing.T) {
	entry := `<form data-challengeentry="9" action="/signin/challenge/totp/9"><input name="e" value="1"></form>` +
		`<form data-challengeentry="3" action="/signin/challenge/other/3"></form>`
	unsupported := totpHeading + challengeForm("/signin/challenge/unknown/1") +
		`<form action="/signin/challenge/skip"><input name="s" value="1"></form>`

	t.Run("skip to totp", func(t *testing.T) {
		fs := newFlowServer(t, signInRoutes(unsupported, map[string]http.HandlerFunc{
			"/signin/challenge/skip":      page(entry),
			"/signin/challenge/totp/9":    page(samlPage),
			"/signin/challenge/unknown/1": page("unused"),
		}))
		ld := details(fs)
		ld.MFAToken = "555555"
		got, err := newTestClient(nil).Authenticate(ld)
		require.NoError(t, err)
		require.Equal(t, "saml-ok", got)
	})

	t.Run("no supported alternative", func(t *testing.T) {
		fs := newFlowServer(t, signInRoutes(unsupported, map[string]http.HandlerFunc{
			"/signin/challenge/skip": page(`<form data-challengeentry="3" action="/signin/challenge/other/3"></form>`),
		}))
		_, err := newTestClient(nil).Authenticate(details(fs))
		require.Error(t, err)
		require.Contains(t, err.Error(), "unable to find supported second factor")
	})

	t.Run("no skip form", func(t *testing.T) {
		fs := newFlowServer(t, signInRoutes(
			totpHeading+challengeForm("/signin/challenge/unknown/1"), nil))
		_, err := newTestClient(nil).Authenticate(details(fs))
		require.Error(t, err)
		require.Contains(t, err.Error(), "unable to extract skip form")
	})
}

func TestAuthenticateChallengeEntryPage(t *testing.T) {
	t.Run("picks supported entry", func(t *testing.T) {
		fs := newFlowServer(t, signInRoutes(
			entryHeading+`<form data-challengeentry="1"></form>`+
				`<form data-challengeentry="2" action="/signin/challenge/totp/2"><input name="e" value="x"></form>`,
			map[string]http.HandlerFunc{"/signin/challenge/totp/2": page(samlPage)}))
		got, err := newTestClient(nil).Authenticate(details(fs))
		require.NoError(t, err)
		require.Equal(t, "saml-ok", got)
	})

	t.Run("nothing supported", func(t *testing.T) {
		fs := newFlowServer(t, signInRoutes(entryHeading, nil))
		_, err := newTestClient(nil).Authenticate(details(fs))
		require.Error(t, err)
		require.Contains(t, err.Error(), "unable to find supported second factor")
	})
}

func TestAuthenticateFailures(t *testing.T) {
	t.Run("invalid password", func(t *testing.T) {
		fs := newFlowServer(t, signInRoutes(`<span class="error-msg">bad</span>`, nil))
		_, err := newTestClient(nil).Authenticate(details(fs))
		require.EqualError(t, err, "error loading challenge page: Invalid username or password")
	})

	t.Run("password error banner", func(t *testing.T) {
		fs := newFlowServer(t, signInRoutes(`<span id="passwordError">Wrong password</span>`, nil))
		_, err := newTestClient(nil).Authenticate(details(fs))
		require.EqualError(t, err, "Password error")
	})

	t.Run("two step verification required", func(t *testing.T) {
		fs := newFlowServer(t, signInRoutes(`<section class="aN1Vld ">policy</section>`, nil))
		_, err := newTestClient(nil).Authenticate(details(fs))
		require.Error(t, err)
		require.Contains(t, err.Error(), "must set-up 2-Step Verification")
	})

	t.Run("no assertion", func(t *testing.T) {
		fs := newFlowServer(t, signInRoutes(`<p>nothing</p>`, nil))
		_, err := newTestClient(nil).Authenticate(details(fs))
		require.EqualError(t, err, "page is missing saml assertion")
	})

	t.Run("first page has no form", func(t *testing.T) {
		fs := newFlowServer(t, map[string]http.HandlerFunc{"/start": page("empty")})
		_, err := newTestClient(nil).Authenticate(details(fs))
		require.Error(t, err)
		require.Contains(t, err.Error(), "error loading first page")
	})

	t.Run("first page unreachable", func(t *testing.T) {
		fs := newFlowServer(t, nil)
		ld := details(fs)
		fs.Close()
		_, err := newTestClient(nil).Authenticate(ld)
		require.Error(t, err)
		require.Contains(t, err.Error(), "failed to make request to login form")
	})

	t.Run("login page never yields a form", func(t *testing.T) {
		fs := newFlowServer(t, map[string]http.HandlerFunc{
			"/start":      page(loginForm("/identifier")),
			"/identifier": page("none"),
		})
		_, err := newTestClient(nil).Authenticate(details(fs))
		require.Error(t, err)
		require.Contains(t, err.Error(), "error loading login page")
	})

	t.Run("challenge form missing", func(t *testing.T) {
		fs := newFlowServer(t, signInRoutes(totpHeading, nil))
		_, err := newTestClient(nil).Authenticate(details(fs))
		require.Error(t, err)
		require.Contains(t, err.Error(), "unable to extract challenge form")
	})
}

func captchaPage(src string) string {
	return `<input id="captchaimg"><div data-auto-init="CaptchaInput"><img ` + src + `></div>` +
		`<form id="challenge" action="/captcha"><input name="Passwd" value=""><input name="t" value="1"></form>`
}

func TestAuthenticateCaptcha(t *testing.T) {
	t.Run("solved", func(t *testing.T) {
		pr := installPrompter(t)
		pr.On("String", "Captcha", "").Return("abc123")
		fs := newFlowServer(t, signInRoutes(captchaPage(`src="/img.png"`), map[string]http.HandlerFunc{
			"/captcha": page(samlPage),
		}))
		got, err := newTestClient(nil).Authenticate(details(fs))
		require.NoError(t, err)
		require.Equal(t, "saml-ok", got)
		require.Equal(t, "abc123", fs.form("/captcha").Get("ca"))
		require.Equal(t, "pw", fs.form("/captcha").Get("Passwd"))
	})

	t.Run("back to password page", func(t *testing.T) {
		pr := installPrompter(t)
		pr.On("String", "Captcha", "").Return("zzz")
		fs := newFlowServer(t, signInRoutes(captchaPage(`src="/img.png"`), map[string]http.HandlerFunc{
			"/captcha":   page(`<input id="password">` + challengeForm("/password2")),
			"/password2": page(samlPage),
		}))
		got, err := newTestClient(nil).Authenticate(details(fs))
		require.NoError(t, err)
		require.Equal(t, "saml-ok", got)
		require.Equal(t, "pw", fs.form("/password2").Get("Passwd"))
	})

	t.Run("password page without form", func(t *testing.T) {
		pr := installPrompter(t)
		pr.On("String", "Captcha", "").Return("zzz")
		fs := newFlowServer(t, signInRoutes(captchaPage(`src="/img.png"`), map[string]http.HandlerFunc{
			"/captcha": page(`<input id="password">`),
		}))
		_, err := newTestClient(nil).Authenticate(details(fs))
		require.Error(t, err)
		require.Contains(t, err.Error(), "error parsing password page after captcha")
	})

	t.Run("image source missing", func(t *testing.T) {
		fs := newFlowServer(t, signInRoutes(captchaPage(``), nil))
		_, err := newTestClient(nil).Authenticate(details(fs))
		require.EqualError(t, err, "captcha image not found but requested")
	})

	t.Run("captcha form missing", func(t *testing.T) {
		pr := installPrompter(t)
		pr.On("String", "Captcha", "").Return("zzz")
		fs := newFlowServer(t, signInRoutes(
			`<input id="captchaimg"><div data-auto-init="CaptchaInput"><img src="/i.png"></div>`, nil))
		_, err := newTestClient(nil).Authenticate(details(fs))
		require.Error(t, err)
		require.Contains(t, err.Error(), "error extracting captcha")
	})

	t.Run("iterm display", func(t *testing.T) {
		t.Setenv("TERM_PROGRAM", "iTerm.app")
		t.Setenv("TERM", "xterm")
		pr := installPrompter(t)
		pr.On("String", "Captcha", "").Return("itm")
		fs := newFlowServer(t, signInRoutes(captchaPage(`src="/img.png"`), map[string]http.HandlerFunc{
			"/img.png": page("png"),
			"/captcha": page(samlPage),
		}))
		got, err := newTestClient(nil).Authenticate(details(fs))
		require.NoError(t, err)
		require.Equal(t, "saml-ok", got)
		require.Equal(t, 1, fs.count("/img.png"))
	})

	t.Run("iterm inside tmux", func(t *testing.T) {
		t.Setenv("TERM_PROGRAM", "iTerm.app")
		t.Setenv("TERM", "screen")
		pr := installPrompter(t)
		pr.On("String", "Captcha", "").Return("tmx")
		fs := newFlowServer(t, signInRoutes(captchaPage(`src="/img.png"`), map[string]http.HandlerFunc{
			"/img.png": page("png"),
			"/captcha": page(samlPage),
		}))
		got, err := newTestClient(nil).Authenticate(details(fs))
		require.NoError(t, err)
		require.Equal(t, "saml-ok", got)
	})

	t.Run("iterm image fetch fails", func(t *testing.T) {
		t.Setenv("TERM_PROGRAM", "iTerm.app")
		fs := newFlowServer(t, signInRoutes(captchaPage(`src="http://127.0.0.1:1/img.png"`), nil))
		_, err := newTestClient(nil).Authenticate(details(fs))
		require.Error(t, err)
		require.Contains(t, err.Error(), "unable to fetch captcha image")
	})
}

func TestExtractInputsByFormIDFallbacks(t *testing.T) {
	t.Run("matches id", func(t *testing.T) {
		d := doc(t, `<form id="challenge" action="/a"><input name="x" value="1"></form>`)
		form, action, err := extractInputsByFormID(d, "gaia_loginform", "challenge")
		require.NoError(t, err)
		require.Equal(t, "https://accounts.example.com/a", action)
		require.Equal(t, "1", form.Get("x"))
	})

	t.Run("falls back to any form", func(t *testing.T) {
		d := doc(t, `<form action="/b"><input name="y" value="2"><input name="novalue"><input value="noname"></form>`)
		form, action, err := extractInputsByFormID(d, "missing")
		require.NoError(t, err)
		require.Equal(t, "https://accounts.example.com/b", action)
		require.Equal(t, "2", form.Get("y"))
		require.Len(t, form, 1)
	})

	t.Run("no forms", func(t *testing.T) {
		_, _, err := extractInputsByFormID(doc(t, `<p>x</p>`), "challenge")
		require.EqualError(t, err, "could not find any forms")
	})

	t.Run("form query without match", func(t *testing.T) {
		_, _, err := extractInputsByFormQuery(doc(t, `<p>x</p>`), "#nope")
		require.Error(t, err)
	})
}

func TestGenerateFullURLIfRelative(t *testing.T) {
	got, err := generateFullURLIfRelative("/path?q=1", "https://host.example.com/a/b")
	require.NoError(t, err)
	require.Equal(t, "https://host.example.com/path?q=1", got)

	got, err = generateFullURLIfRelative("https://other.example.com/x", "https://host.example.com/a")
	require.NoError(t, err)
	require.Equal(t, "https://other.example.com/x", got)

	_, err = generateFullURLIfRelative("/x", "://bad")
	require.Error(t, err)
}

func TestKeyHandleHelpers(t *testing.T) {
	require.True(t, isKeyHandle("dGVzdA==", "other"))
	require.False(t, isKeyHandle("dGVzdA==", "dGVzdA=="))
	require.False(t, isKeyHandle("not base64!", "other"))

	require.Equal(t, "https://a.example.com", isAppId(`{"appid":"https://a.example.com"}`))
	require.Equal(t, "", isAppId(`not json`))
	require.Equal(t, "", isAppId(`{"appid":5}`))

	appID, handles := filterKeyHandleList(
		[]interface{}{nil, 7, `{"appid":"app"}`, "dGVzdA==", []interface{}{"c2Vjb25k"}}, "nonce")
	require.Equal(t, "app", appID)
	require.Equal(t, []string{"dGVzdA==", "c2Vjb25k"}, handles)

	d := doc(t, `<div jsname="C0oDBd" data-challenge-ui='x{"k":[["{\"appid\":\"https://x\"}","dGVzdA==","bm9uY2U="]],"n":"s"}y'></div>`+
		`<div jsname="C0oDBd"></div>`)
	appID, handles = extractKeyHandles(d, "bm9uY2U=")
	require.Equal(t, "https://x", appID)
	require.Equal(t, []string{"dGVzdA=="}, handles)
}

func TestFormTextHelpers(t *testing.T) {
	d := doc(t, `<h2>one</h2><h2>two</h2><span class="error-msg">first</span><span class="error-msg">last</span>`+
		`<div data-a="1" data-b="2"></div><input name="f" value="val">`)
	require.Equal(t, "two", extractNodeText(d, "h2", "two"))
	require.Equal(t, "", extractNodeText(d, "h2", "three"))
	require.Equal(t, "last", mustFindErrorMsg(d))
	require.Equal(t, map[string]string{"data-a": "1"}, extractDataAttributes(d, "div[data-a]", []string{"data-a", "data-z"}))
	require.Equal(t, "val", mustFindInputByName(d, "f"))
	require.Equal(t, "", mustFindInputByName(d, "absent"))
	require.NoError(t, isMissing2StepSetup(d))
}

func TestDevicePushNumberHeuristic(t *testing.T) {
	d := doc(t, `<form id="challenge"><b>Tap</b><span>37</span><input value="99"></form>`)
	require.Equal(t, "37", extractDevicePushExtraNumber(d))
	require.Equal(t, "", extractDevicePushExtraNumber(doc(t, `<form id="challenge"><span>1234</span></form>`)))
}

func TestPostJSONAndResponsePage(t *testing.T) {
	fs := newFlowServer(t, map[string]http.HandlerFunc{
		"/json": func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "application/json", r.Header.Get("Content-Type"))
			page("ok")(w, r)
		},
		"/resp": page(samlPage),
	})
	kc := newTestClient(nil)

	res, err := kc.postJSON(fs.URL+"/json", map[string]string{"a": "b"}, "ref")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, res.StatusCode)
	_ = res.Body.Close()

	_, err = kc.postJSON("http://127.0.0.1:1/x", nil, "ref")
	require.Error(t, err)
	_, err = kc.postJSON("://bad", nil, "ref")
	require.Error(t, err)

	d, err := kc.loadResponsePage(fs.URL+"/resp", "ref", url.Values{"a": {"b"}})
	require.NoError(t, err)
	require.Equal(t, "saml-ok", mustFindInputByName(d, "SAMLResponse"))
	require.Equal(t, "b", fs.form("/resp").Get("a"))

	_, err = kc.loadResponsePage("http://127.0.0.1:1/x", "ref", nil)
	require.Error(t, err)
	_, err = kc.loadResponsePage("://bad", "ref", nil)
	require.Error(t, err)
}

func TestRequestBuildErrors(t *testing.T) {
	kc := newTestClient(nil)
	_, _, err := kc.loadLoginPage("://bad", "ref", url.Values{})
	require.Error(t, err)
	_, err = kc.loadChallengePage("://bad", "ref", url.Values{}, &creds.LoginDetails{})
	require.Error(t, err)
	_, err = kc.loadAlternateChallengePage("://bad", "ref", url.Values{}, &creds.LoginDetails{})
	require.Error(t, err)
	_, _, err = kc.loadLoginPage("http://127.0.0.1:1/x", "ref", url.Values{})
	require.Error(t, err)
	_, err = kc.loadChallengePage("http://127.0.0.1:1/x", "ref", url.Values{}, &creds.LoginDetails{})
	require.Error(t, err)
	_, err = kc.loadAlternateChallengePage("http://127.0.0.1:1/x", "ref", url.Values{}, &creds.LoginDetails{})
	require.Error(t, err)
}

type stubFinder struct {
	device u2fhost.Device
	err    error
}

func (s *stubFinder) findDevice() (u2fhost.Device, error) { return s.device, s.err }

func TestU2FClientPaths(t *testing.T) {
	t.Run("no device found is returned at once", func(t *testing.T) {
		_, err := NewU2FClient("n", "a", "f", "k", &stubFinder{err: errNoDeviceFound})
		require.Equal(t, errNoDeviceFound, err)
	})

	t.Run("real finder with no hardware", func(t *testing.T) {
		dev, err := (&U2FDeviceFinder{}).findDevice()
		if err == nil {
			dev.Close()
			t.Skip("a U2F device is attached")
		}
		require.Error(t, err)
	})

	t.Run("nil device", func(t *testing.T) {
		_, err := (&U2FClient{}).ChallengeU2F()
		require.EqualError(t, err, "No Device Found")
	})

	t.Run("device error is returned", func(t *testing.T) {
		device := &mocks.U2FDevice{}
		device.On("Authenticate", &u2fhost.AuthenticateRequest{
			Challenge: "dGVzdAo", AppId: "app", Facet: "facet", KeyHandle: "dGVzdAo",
		}).Return(nil, errors.New("boom"))
		device.On("Close").Return()
		c, err := NewU2FClient("dGVzdAo=", "app", "facet", "dGVzdAo=", &stubFinder{device: device})
		require.NoError(t, err)
		_, err = c.ChallengeU2F()
		require.EqualError(t, err, "boom")
	})

	t.Run("touch prompt then success", func(t *testing.T) {
		device := &mocks.U2FDevice{}
		calls := 0
		device.On("Authenticate", &u2fhost.AuthenticateRequest{
			Challenge: "dGVzdAo", AppId: "app", Facet: "facet", KeyHandle: "dGVzdAo",
		}).Return(func(*u2fhost.AuthenticateRequest) *u2fhost.AuthenticateResponse {
			return &u2fhost.AuthenticateResponse{}
		}, func(*u2fhost.AuthenticateRequest) error {
			calls++
			if calls < 2 {
				return &u2fhost.TestOfUserPresenceRequiredError{}
			}
			return nil
		})
		device.On("Close").Return()
		c, err := NewU2FClient("dGVzdAo=", "app", "facet", "dGVzdAo=", &stubFinder{device: device})
		require.NoError(t, err)
		out, err := c.ChallengeU2F()
		require.NoError(t, err)
		require.Contains(t, out, "{")
		require.Equal(t, 2, calls)
	})

	t.Run("invalid base64 panics", func(t *testing.T) {
		require.Panics(t, func() { b64Safe("***") })
	})
}
