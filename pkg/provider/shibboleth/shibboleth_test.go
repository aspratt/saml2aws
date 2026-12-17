package shibboleth

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/mocks"
	"github.com/versent/saml2aws/v2/pkg/cfg"
	"github.com/versent/saml2aws/v2/pkg/creds"
	"github.com/versent/saml2aws/v2/pkg/prompter"
)

const (
	idpHost = "idp.example.test"
	duoHost = "api-0000.duo.example.test"

	loginPage = `<html><body><form method="post" action="/idp/profile/SAML2/Unsolicited/SSO?execution=e1s1">
<input type="hidden" name="csrf_token" value="csrf-login"/>
<input type="text" name="j_username"/>
<input type="password" name="j_password"/>
<input type="hidden" name="flag" value="kept"/>
<input type="text" name="email_address"/>
</form></body></html>`

	samlPage = `<html><body><form method="post" action="https://signin.aws.amazon.com/saml">` +
		`<input type="hidden" name="SAMLResponse" value="c2hpYi1hc3NlcnRpb24="/></form></body></html>`

	duoPage = `<html><body><iframe id="duo_iframe" data-host="` + duoHost + `" ` +
		`data-sig-request="TX|abc:APP|def" data-post-action="/idp/profile/SAML2/Unsolicited/SSO?execution=e1s2">` +
		`</iframe><input type="hidden" name="csrf_token" value="csrf-duo"/></body></html>`
)

// redirectTransport sends every request, whatever its host or scheme, to the
// test server over plain HTTP while preserving the original Host header so the
// handler can route on it. This lets the hard-coded https Duo URLs be tested.
type redirectTransport struct {
	target string
	fail   func(*http.Request) error
}

func (rt *redirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.fail != nil {
		if err := rt.fail(req); err != nil {
			return nil, err
		}
	}
	r := req.Clone(req.Context())
	if r.Host == "" {
		r.Host = req.URL.Host
	}
	r.URL.Scheme = "http"
	r.URL.Host = rt.target
	res, err := http.DefaultTransport.RoundTrip(r)
	if res != nil {
		// report the original request so callers see the logical host
		res.Request = req
	}
	return res, err
}

type recorder struct {
	mu    sync.Mutex
	calls []string
	forms map[string]url.Values
}

func (r *recorder) record(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_ = req.ParseForm()
	key := req.Method + " " + req.Host + req.URL.Path
	r.calls = append(r.calls, key)
	if r.forms == nil {
		r.forms = map[string]url.Values{}
	}
	r.forms[key] = req.PostForm
}

func (r *recorder) form(key string) url.Values {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.forms[key]
}

func newClient(t *testing.T, mfa string, h http.HandlerFunc) (*Client, *redirectTransport) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	c, err := New(&cfg.IDPAccount{MFA: mfa, AmazonWebservicesURN: "urn:amazon:webservices"})
	require.NoError(t, err)
	rt := &redirectTransport{target: strings.TrimPrefix(srv.URL, "http://")}
	c.client.Transport = rt
	return c, rt
}

func details() *creds.LoginDetails {
	return &creds.LoginDetails{URL: "https://" + idpHost, Username: "user@example.test", Password: "s3cret"}
}

func useMockPrompter(t *testing.T) *mocks.Prompter {
	t.Helper()
	orig := prompter.ActivePrompter
	m := &mocks.Prompter{}
	prompter.SetPrompter(m)
	t.Cleanup(func() {
		prompter.SetPrompter(orig)
		m.AssertExpectations(t)
	})
	return m
}

// idpHandler serves the login form on GET and the given page on the login POST.
func idpHandler(rec *recorder, login, afterLogin string, duo http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		switch {
		case r.Host == duoHost && duo != nil:
			duo(w, r)
		case r.Method == http.MethodGet:
			fmt.Fprint(w, login)
		case r.URL.Query().Get("execution") == "e1s2":
			fmt.Fprint(w, samlPage)
		default:
			fmt.Fprint(w, afterLogin)
		}
	}
}

func TestNew(t *testing.T) {
	c, err := New(&cfg.IDPAccount{SkipVerify: true})
	require.NoError(t, err)
	assert.NotNil(t, c.client)
	assert.NotNil(t, c.idpAccount)
}

func TestAuthenticateNoMFA(t *testing.T) {
	rec := &recorder{}
	c, _ := newClient(t, "", idpHandler(rec, loginPage, samlPage, nil))

	got, err := c.Authenticate(details())
	require.NoError(t, err)
	assert.Equal(t, "c2hpYi1hc3NlcnRpb24=", got)

	assert.Equal(t, []string{
		"GET " + idpHost + "/idp/profile/SAML2/Unsolicited/SSO",
		"POST " + idpHost + "/idp/profile/SAML2/Unsolicited/SSO",
	}, rec.calls)

	form := rec.form("POST " + idpHost + "/idp/profile/SAML2/Unsolicited/SSO")
	assert.Equal(t, "user@example.test", form.Get("j_username"))
	assert.Equal(t, "s3cret", form.Get("j_password"))
	assert.Equal(t, "user@example.test", form.Get("email_address"))
	assert.Equal(t, "csrf-login", form.Get("csrf_token"))
	assert.Equal(t, "kept", form.Get("flag"))
	_, ok := form["_eventId_proceed"]
	assert.True(t, ok)
}

func TestAuthenticateUsesProviderIDInRequest(t *testing.T) {
	var query string
	c, _ := newClient(t, "", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			query = r.URL.RawQuery
			fmt.Fprint(w, loginPage)
			return
		}
		fmt.Fprint(w, samlPage)
	})

	_, err := c.Authenticate(details())
	require.NoError(t, err)
	assert.Equal(t, "providerId=urn:amazon:webservices", query)
}

func TestAuthenticateMissingFormAction(t *testing.T) {
	c, _ := newClient(t, "", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><form><input name="j_username"/></form></body></html>`)
	})

	got, err := c.Authenticate(details())
	assert.Empty(t, got)
	assert.EqualError(t, err, "unable to locate IDP authentication form submit URL")
}

func TestAuthenticateGetFailure(t *testing.T) {
	c, rt := newClient(t, "", func(w http.ResponseWriter, r *http.Request) {})
	rt.fail = func(*http.Request) error { return errors.New("dial refused") }

	_, err := c.Authenticate(details())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "error retrieving form")
	assert.Contains(t, err.Error(), "dial refused")
}

func TestAuthenticateLoginPostFailure(t *testing.T) {
	c, rt := newClient(t, "", idpHandler(&recorder{}, loginPage, samlPage, nil))
	rt.fail = func(r *http.Request) error {
		if r.Method == http.MethodPost {
			return errors.New("connection reset")
		}
		return nil
	}

	_, err := c.Authenticate(details())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "error retrieving login form results")
}

func duoHandler(t *testing.T, factor *string, passcode *string, results ...string) http.HandlerFunc {
	t.Helper()
	statusCalls := 0
	return func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		switch r.URL.Path {
		case "/frame/web/v1/auth":
			assert.Equal(t, "TX|abc", r.URL.Query().Get("tx"))
			fmt.Fprint(w, `<html><body><input name="sid" value="sid&#43;1"/></body></html>`)
		case "/frame/prompt":
			assert.Equal(t, "sid+1", r.PostForm.Get("sid"))
			if factor != nil {
				*factor = r.PostForm.Get("factor")
			}
			if passcode != nil {
				*passcode = r.PostForm.Get("passcode")
			}
			fmt.Fprint(w, `{"stat":"OK","response":{"txid":"tx-9"}}`)
		case "/frame/status":
			assert.Equal(t, "tx-9", r.PostForm.Get("txid"))
			res := results[statusCalls]
			statusCalls++
			fmt.Fprint(w, res)
		case "/frame/status/result":
			fmt.Fprint(w, `{"response":{"cookie":"duo-cookie"}}`)
		default:
			http.NotFound(w, r)
		}
	}
}

const duoSuccess = `{"response":{"result":"SUCCESS","status":"Success. Logging you in...","result_url":"/frame/status/result"}}`

func TestAuthenticateAutoMFADuoFactors(t *testing.T) {
	tests := []struct {
		name       string
		option     string
		prompt     bool
		wantFactor string
		wantCode   string
	}{
		{"push", "Duo Push", false, "Duo Push", ""},
		{"phone call", "Phone Call", false, "Phone Call", ""},
		{"passcode", "Passcode", false, "Passcode", "555111"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := useMockPrompter(t)
			if tt.option == "Passcode" {
				m.On("StringRequired", "Enter passcode").Return("555111").Once()
			}

			var factor, passcode string
			rec := &recorder{}
			c, _ := newClient(t, "Auto", idpHandler(rec, loginPage, duoPage,
				duoHandler(t, &factor, &passcode, duoSuccess)))
			ld := details()
			ld.DuoMFAOption = tt.option

			got, err := c.Authenticate(ld)
			require.NoError(t, err)
			assert.Equal(t, "c2hpYi1hc3NlcnRpb24=", got)
			assert.Equal(t, tt.wantFactor, factor)
			assert.Equal(t, tt.wantCode, passcode)

			final := rec.form("POST " + idpHost + "/idp/profile/SAML2/Unsolicited/SSO")
			assert.Equal(t, "proceed", final.Get("_eventId"))
			assert.Equal(t, "duo-cookie:APP|def", final.Get("sig_response"))
			assert.Equal(t, "csrf-duo", final.Get("csrf_token"))
		})
	}
}

func TestAuthenticateAutoMFADuoPromptsForFactor(t *testing.T) {
	m := useMockPrompter(t)
	m.On("Choose", "Select a DUO MFA Option", []string{"Duo Push", "Phone Call", "Passcode"}).Return(1).Once()

	var factor string
	c, _ := newClient(t, "Auto", idpHandler(&recorder{}, loginPage, duoPage,
		duoHandler(t, &factor, nil, duoSuccess)))

	_, err := c.Authenticate(details())
	require.NoError(t, err)
	assert.Equal(t, "Phone Call", factor)
}

func TestAuthenticateAutoMFADuoBypass(t *testing.T) {
	c, _ := newClient(t, "Auto", idpHandler(&recorder{}, loginPage, duoPage,
		func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `<html><body><input name="js_cookie" value="bypass-cookie"/></body></html>`)
		}))

	got, err := c.Authenticate(details())
	require.NoError(t, err)
	assert.Equal(t, "c2hpYi1hc3NlcnRpb24=", got)
}

func TestVerifyDuoMfaPollsPendingPush(t *testing.T) {
	if testing.Short() {
		t.Skip("polls with a 3s delay")
	}
	pending := `{"response":{"result":"PENDING","status":"Pushed a login request"}}`
	c, _ := newClient(t, "Auto", duoHandler(t, nil, nil, pending, duoSuccess))
	ld := &creds.LoginDetails{DuoMFAOption: "Duo Push"}

	cookie, err := verifyDuoMfa(c, ld, duoHost, "https://"+idpHost+"/parent", "TX|abc")
	require.NoError(t, err)
	assert.Equal(t, "duo-cookie", cookie)
}

func TestParseTokens(t *testing.T) {
	host, action, tx, app, csrf, err := parseTokens(duoPage)
	require.NoError(t, err)
	assert.Equal(t, duoHost, host)
	assert.Equal(t, "/idp/profile/SAML2/Unsolicited/SSO?execution=e1s2", action)
	assert.Equal(t, "TX|abc", tx)
	assert.Equal(t, "APP|def", app)
	assert.Equal(t, "csrf-duo", csrf)
}

func TestParseTokensWithoutCSRF(t *testing.T) {
	page := strings.Replace(duoPage, `<input type="hidden" name="csrf_token" value="csrf-duo"/>`, "", 1)
	_, _, _, _, csrf, err := parseTokens(page)
	require.NoError(t, err)
	assert.Empty(t, csrf)
}

func TestParseTokensMissingFieldsReturnError(t *testing.T) {
	cases := []string{
		`<html>no duo iframe</html>`,
		`<iframe data-sig-request="TX|abc:APP|def" data-post-action="/a"></iframe>`,
		`<iframe data-host="duo.example" data-sig-request="TX|abc:APP|def"></iframe>`,
		`<iframe data-host="duo.example" data-sig-request="no-colon" data-post-action="/a"></iframe>`,
	}
	for _, html := range cases {
		_, _, _, _, _, err := parseTokens(html)
		require.Error(t, err)
	}
}

func TestExtractSamlResponse(t *testing.T) {
	rec := httptest.NewRecorder()
	fmt.Fprint(rec, samlPage)

	got, err := extractSamlResponse(rec.Result())
	require.NoError(t, err)
	assert.Equal(t, "c2hpYi1hc3NlcnRpb24=", got)
}

func TestExtractSamlResponseMissingReturnsError(t *testing.T) {
	rec := httptest.NewRecorder()
	fmt.Fprint(rec, `<html><body>no assertion</body></html>`)

	got, err := extractSamlResponse(rec.Result())
	assert.Empty(t, got)
	require.Error(t, err)
}

func TestAuthenticateMFAErrorsReturnNonNilErrorWithoutPanic(t *testing.T) {
	t.Run("missing duo tokens in MFA page", func(t *testing.T) {
		c, _ := newClient(t, "Auto", idpHandler(&recorder{}, loginPage, `<html><body>bad mfa</body></html>`, nil))
		got, err := c.Authenticate(details())
		assert.Empty(t, got)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "error verifying MFA")
	})

	t.Run("missing sid in Duo iframe returns error", func(t *testing.T) {
		c, _ := newClient(t, "Auto", idpHandler(&recorder{}, loginPage, duoPage,
			func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, `<html><body>no sid</body></html>`)
			}))
		got, err := c.Authenticate(details())
		assert.Empty(t, got)
		require.Error(t, err)
	})

	t.Run("empty js_cookie bypass returns error", func(t *testing.T) {
		c, _ := newClient(t, "Auto", idpHandler(&recorder{}, loginPage, duoPage,
			func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, `<html><body><input name="js_cookie" value=""/></body></html>`)
			}))
		got, err := c.Authenticate(details())
		assert.Empty(t, got)
		require.Error(t, err)
	})
}

func TestUpdateFormData(t *testing.T) {
	ld := &creds.LoginDetails{Username: "u", Password: "p"}
	form := url.Values{}
	d, err := goquery.NewDocumentFromReader(strings.NewReader(
		`<input name="j_username"/><input name="Email"/><input name="j_password"/>` +
			`<input name="hidden" value="h"/><input name="novalue"/><input value="orphan"/>`))
	require.NoError(t, err)
	d.Find("input").Each(func(_ int, s *goquery.Selection) { updateFormData(form, s, ld) })

	assert.Equal(t, url.Values{
		"_eventId_proceed": {"", "", "", "", "", ""},
		"j_username":       {"u"},
		"Email":            {"u"},
		"j_password":       {"p"},
		"hidden":           {"h"},
	}, form)
}
