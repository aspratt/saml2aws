package adfs

import (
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
	loginPage = `<html><body><form method="post" action="/adfs/ls/?client-request-id=abc">
<input type="hidden" name="AuthMethod" value="FormsAuthentication"/>
<input type="text" name="UserName"/>
<input type="password" name="Password"/>
<input type="hidden" name="Kmsi" value="  "/>
<input type="hidden" name="HiddenUserField" value="ignored"/>
<input type="submit" value="Sign in"/>
</form></body></html>`

	samlPage = `<html><body><form method="post" action="https://signin.aws.amazon.com/saml">
<input type="hidden" name="SAMLResponse" value="c2FtbC1hc3NlcnRpb24="/>
</form></body></html>`
)

func mfaPage(inputs string) string {
	return `<html><body><form method="post" action="/adfs/ls/?client-request-id=abc">` + inputs + `</form></body></html>`
}

// stepServer serves GET requests with the login page and answers each POST
// with the next page in posts, recording the submitted forms.
type stepServer struct {
	*httptest.Server
	mu    sync.Mutex
	getQ  []string
	forms []url.Values
}

func newStepServer(t *testing.T, login string, posts ...string) *stepServer {
	t.Helper()
	s := &stepServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.Method == http.MethodGet {
			s.getQ = append(s.getQ, r.URL.RawQuery)
			fmt.Fprint(w, login)
			return
		}
		require.NoError(t, r.ParseForm())
		s.forms = append(s.forms, r.PostForm)
		idx := len(s.forms) - 1
		if idx >= len(posts) {
			http.Error(w, "unexpected post", http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, posts[idx])
	}))
	t.Cleanup(s.Close)
	return s
}

func newClient(t *testing.T, account *cfg.IDPAccount) *Client {
	t.Helper()
	c, err := New(account)
	require.NoError(t, err)
	return c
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

func details(base string) *creds.LoginDetails {
	return &creds.LoginDetails{URL: base, Username: "user@example.test", Password: "s3cret"}
}

func doc(t *testing.T, markup string) *goquery.Document {
	t.Helper()
	d, err := goquery.NewDocumentFromReader(strings.NewReader(markup))
	require.NoError(t, err)
	return d
}

func TestNew(t *testing.T) {
	c, err := New(&cfg.IDPAccount{SkipVerify: true, HttpAttemptsCount: "2", HttpRetryDelay: "1"})
	require.NoError(t, err)
	require.NotNil(t, c.client)
	assert.NotNil(t, c.idpAccount)
}

func TestAuthenticateFormsLogin(t *testing.T) {
	srv := newStepServer(t, loginPage, samlPage)
	c := newClient(t, &cfg.IDPAccount{AmazonWebservicesURN: "urn:amazon:webservices"})

	got, err := c.Authenticate(details(srv.URL))
	require.NoError(t, err)
	assert.Equal(t, "c2FtbC1hc3NlcnRpb24=", got)

	require.Len(t, srv.getQ, 1)
	assert.Equal(t, "loginToRp=urn%3Aamazon%3Awebservices", srv.getQ[0])

	require.Len(t, srv.forms, 1)
	form := srv.forms[0]
	assert.Equal(t, "user@example.test", form.Get("UserName"))
	assert.Equal(t, "s3cret", form.Get("Password"))
	assert.Equal(t, "FormsAuthentication", form.Get("AuthMethod"))
	// whitespace-only Kmsi values are dropped, hidden user-like fields are not filled
	_, hasKmsi := form["Kmsi"]
	assert.False(t, hasKmsi)
	_, hasHidden := form["HiddenUserField"]
	assert.False(t, hasHidden)
}

func TestAuthenticateKeepsKmsiValue(t *testing.T) {
	page := strings.Replace(loginPage, `value="  "`, `value=" true "`, 1)
	srv := newStepServer(t, page, samlPage)
	c := newClient(t, &cfg.IDPAccount{})

	_, err := c.Authenticate(details(srv.URL))
	require.NoError(t, err)
	assert.Equal(t, "true", srv.forms[0].Get("Kmsi"))
}

func TestAuthenticateAbsoluteActionURL(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, samlPage)
	}))
	t.Cleanup(target.Close)

	page := strings.Replace(loginPage, `/adfs/ls/?client-request-id=abc`, target.URL+"/submit", 1)
	srv := newStepServer(t, page)
	c := newClient(t, &cfg.IDPAccount{})

	got, err := c.Authenticate(details(srv.URL))
	require.NoError(t, err)
	assert.Equal(t, "c2FtbC1hc3NlcnRpb24=", got)
	assert.Empty(t, srv.forms, "form must be posted to the absolute URL, not the login server")
}

func TestAuthenticateMissingFormAction(t *testing.T) {
	srv := newStepServer(t, `<html><body><form><input name="UserName"/></form></body></html>`)
	c := newClient(t, &cfg.IDPAccount{})

	got, err := c.Authenticate(details(srv.URL))
	assert.Empty(t, got)
	assert.EqualError(t, err, "unable to locate IDP authentication form submit URL")
}

func TestAuthenticateGetFailure(t *testing.T) {
	srv := newStepServer(t, loginPage)
	base := srv.URL
	srv.Close()
	c := newClient(t, &cfg.IDPAccount{})

	_, err := c.Authenticate(details(base))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to get adfs page")
}

func TestAuthenticateSubmitFailure(t *testing.T) {
	// the login page points the form at a closed server
	closed := httptest.NewServer(http.NotFoundHandler())
	dead := closed.URL
	closed.Close()
	srv := newStepServer(t, strings.Replace(loginPage, `/adfs/ls/?client-request-id=abc`, dead, 1))
	c := newClient(t, &cfg.IDPAccount{})

	_, err := c.Authenticate(details(srv.URL))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to submit adfs auth form")
}

func TestAuthenticateUnclassifiedResponse(t *testing.T) {
	srv := newStepServer(t, loginPage, `<html><body><p>Invalid credentials</p></body></html>`)
	c := newClient(t, &cfg.IDPAccount{})

	got, err := c.Authenticate(details(srv.URL))
	assert.Empty(t, got)
	assert.EqualError(t, err, "unable to classify response from auth server")
}

func TestAuthenticateMFAWithConfiguredToken(t *testing.T) {
	tests := []struct {
		name      string
		mfaInputs string
		field     string
	}{
		{"oath code", `<input type="hidden" name="AuthMethod" value="OathAuth"/><input name="OathCode"/><input type="hidden" name="Context" value="ctx1"/>`, "OathCode"},
		{"vip upn", `<input type="hidden" name="AuthMethod" value="VIPAuthenticationProviderUPN"/><input name="VerificationCode"/><input type="hidden" name="Context" value="ctx1"/>`, "VerificationCode"},
		{"vip windows account", `<input type="hidden" name="AuthMethod" value="VIPAuthenticationProviderWindowsAccountName"/><input name="security_code"/><input type="hidden" name="Context" value="ctx1"/>`, "security_code"},
		{"defender", `<input type="hidden" name="AuthMethod" value="Defender AD FS Adapter"/><input name="ChallengeQuestionAnswer"/><input type="hidden" name="Context" value="ctx1"/>`, "ChallengeQuestionAnswer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newStepServer(t, loginPage, mfaPage(tt.mfaInputs), samlPage)
			c := newClient(t, &cfg.IDPAccount{})
			ld := details(srv.URL)
			ld.MFAToken = "123456"

			got, err := c.Authenticate(ld)
			require.NoError(t, err)
			assert.Equal(t, "c2FtbC1hc3NlcnRpb24=", got)

			require.Len(t, srv.forms, 2)
			assert.Equal(t, "123456", srv.forms[1].Get(tt.field))
			assert.Equal(t, "ctx1", srv.forms[1].Get("Context"))
		})
	}
}

func TestAuthenticateMFAPromptsForToken(t *testing.T) {
	m := useMockPrompter(t)
	m.On("RequestSecurityCode", "000000").Return("654321").Once()

	srv := newStepServer(t, loginPage,
		mfaPage(`<input name="OathCode"/>`),
		samlPage)
	c := newClient(t, &cfg.IDPAccount{})

	got, err := c.Authenticate(details(srv.URL))
	require.NoError(t, err)
	assert.Equal(t, "c2FtbC1hc3NlcnRpb24=", got)
	assert.Equal(t, "654321", srv.forms[1].Get("OathCode"))
}

func TestAuthenticateMFARetriesAfterBadCode(t *testing.T) {
	m := useMockPrompter(t)
	m.On("RequestSecurityCode", "000000").Return("222222").Once()

	oath := mfaPage(`<input name="OathCode"/>`)
	srv := newStepServer(t, loginPage, oath, oath, samlPage)
	c := newClient(t, &cfg.IDPAccount{})
	ld := details(srv.URL)
	ld.MFAToken = "111111"

	_, err := c.Authenticate(ld)
	require.NoError(t, err)
	require.Len(t, srv.forms, 3)
	assert.Equal(t, "111111", srv.forms[1].Get("OathCode"))
	// the configured token is single use, the retry asks the user
	assert.Equal(t, "222222", srv.forms[2].Get("OathCode"))
}

func TestAuthenticateAzureMFAWait(t *testing.T) {
	azure := mfaPage(`<input type="hidden" name="AuthMethod" value="AzureMfaAuthentication"/>` +
		`<input type="hidden" name="Context" value="azctx"/>` +
		`<p id="validEntropyNumber">42</p><p id="instructions">Approve the request</p>`)
	srv := newStepServer(t, loginPage, azure, samlPage)
	c := newClient(t, &cfg.IDPAccount{})

	got, err := c.Authenticate(details(srv.URL))
	require.NoError(t, err)
	assert.Equal(t, "c2FtbC1hc3NlcnRpb24=", got)

	require.Len(t, srv.forms, 2)
	assert.Equal(t, "AzureMfaAuthentication", srv.forms[1].Get("AuthMethod"))
	assert.Equal(t, "azctx", srv.forms[1].Get("Context"))
}

func TestAuthenticateAzureMFAServerWait(t *testing.T) {
	azure := mfaPage(`<input type="hidden" name="AuthMethod" value="AzureMfaServerAuthentication"/>`)
	srv := newStepServer(t, loginPage, azure, samlPage)
	c := newClient(t, &cfg.IDPAccount{})

	got, err := c.Authenticate(details(srv.URL))
	require.NoError(t, err)
	assert.Equal(t, "c2FtbC1hc3NlcnRpb24=", got)
}

func TestAuthenticateAzureMFAServerError(t *testing.T) {
	azure := mfaPage(`<input type="hidden" name="AuthMethod" value="AzureMfaServerAuthentication"/>`)
	failed := mfaPage(`<label id="errorText">Authentication denied</label>`)
	srv := newStepServer(t, loginPage, azure, failed)
	c := newClient(t, &cfg.IDPAccount{})

	_, err := c.Authenticate(details(srv.URL))
	assert.EqualError(t, err, "Authentication denied")
}

func TestCheckResponse(t *testing.T) {
	tests := []struct {
		name   string
		markup string
		want   AuthResponseType
		saml   string
	}{
		{"saml response", `<input name="SAMLResponse" value="abc"/>`, SAML_RESPONSE, "abc"},
		{"oath code", `<input name="OathCode"/>`, MFA_PROMPT, ""},
		{"verification code", `<input name="VerificationCode"/>`, MFA_PROMPT, ""},
		{"vip upn", `<input name="AuthMethod" value="VIPAuthenticationProviderUPN"/>`, MFA_PROMPT, ""},
		{"vip windows", `<input name="AuthMethod" value="VIPAuthenticationProviderWindowsAccountName"/>`, MFA_PROMPT, ""},
		{"defender", `<input name="AuthMethod" value="Defender AD FS Adapter"/>`, MFA_PROMPT, ""},
		{"azure", `<input name="AuthMethod" value="AzureMfaAuthentication"/>`, AZURE_MFA_WAIT, ""},
		{"azure server", `<input name="AuthMethod" value="AzureMfaServerAuthentication"/>`, AZURE_MFA_SERVER_WAIT, ""},
		{"forms method is unknown", `<input name="AuthMethod" value="FormsAuthentication"/>`, UNKNOWN, ""},
		{"no inputs", `<p>nothing</p>`, UNKNOWN, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, saml, err := checkResponse(doc(t, tt.markup))
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.saml, saml)
		})
	}
}

func TestUpdateFormData(t *testing.T) {
	ld := &creds.LoginDetails{Username: "u", Password: "p"}
	form := url.Values{}
	doc(t, `<input name="UserName"/><input name="Email"/><input name="Password"/>`+
		`<input type="hidden" name="UserHidden"/><input type="hidden" name="PassHidden"/>`+
		`<input type="hidden" name="EmailHidden"/><input name="Token" value="t1"/>`+
		`<input name="NoValue"/><input value="orphan"/>`).
		Find("input").Each(func(_ int, s *goquery.Selection) { updateFormData(form, s, ld) })

	assert.Equal(t, url.Values{
		"UserName": {"u"},
		"Email":    {"u"},
		"Password": {"p"},
		"Token":    {"t1"},
	}, form)
}

func TestUpdateOTPFormData(t *testing.T) {
	form := url.Values{}
	doc(t, `<input name="security_code"/><input name="VerificationCode"/>`+
		`<input name="ChallengeQuestionAnswer"/><input name="OathCode"/>`+
		`<input name="Context" value="c"/><input name="Bare"/><input value="x"/>`).
		Find("input").Each(func(_ int, s *goquery.Selection) { updateOTPFormData(form, s, "999") })

	assert.Equal(t, url.Values{
		"security_code":           {"999"},
		"VerificationCode":        {"999"},
		"ChallengeQuestionAnswer": {"999"},
		"OathCode":                {"999"},
		"Context":                 {"c"},
	}, form)
}
