package shibbolethecp

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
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

func TestNew(t *testing.T) {
	c, err := New(&cfg.IDPAccount{SkipVerify: true})
	require.NoError(t, err)
	require.NotNil(t, c)
}

func TestAuthenticate_Success(t *testing.T) {
	body, err := os.ReadFile("testdata/ecp_soap_response_success.xml")
	require.NoError(t, err)

	var gotUser, gotPass, gotFactor, gotPasscode, gotBody string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotPass, _ = r.BasicAuth()
		gotFactor = r.Header.Get(SHIB_DUO_FACTOR)
		gotPasscode = r.Header.Get(SHIB_DUO_PASSCODE)
		b := make([]byte, 4096)
		n, _ := r.Body.Read(b)
		gotBody = string(b[:n])
		_, _ = w.Write(body)
	}))
	defer ts.Close()

	acct := &cfg.IDPAccount{MFA: "auto", AmazonWebservicesURN: "urn:amazon:webservices"}
	c, err := New(acct)
	require.NoError(t, err)

	out, err := c.Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.NoError(t, err)
	dec, err := base64.StdEncoding.DecodeString(out)
	require.NoError(t, err)
	assert.Contains(t, string(dec), "Response")
	assert.Equal(t, "u", gotUser)
	assert.Equal(t, "p", gotPass)
	assert.Equal(t, "auto", gotFactor)
	assert.Empty(t, gotPasscode)
	assert.Contains(t, gotBody, "urn:amazon:webservices")
}

func TestAuthenticate_PasscodeFromLoginDetails(t *testing.T) {
	body, err := os.ReadFile("testdata/ecp_soap_response_success.xml")
	require.NoError(t, err)
	var gotPasscode string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPasscode = r.Header.Get(SHIB_DUO_PASSCODE)
		_, _ = w.Write(body)
	}))
	defer ts.Close()

	c, err := New(&cfg.IDPAccount{MFA: "passcode"})
	require.NoError(t, err)
	_, err = c.Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p", MFAToken: "123456"})
	require.NoError(t, err)
	assert.Equal(t, "123456", gotPasscode)
}

func TestAuthenticate_PasscodePrompted(t *testing.T) {
	body, err := os.ReadFile("testdata/ecp_soap_response_success.xml")
	require.NoError(t, err)
	pr := setMockPrompter(t)
	pr.Mock.On("RequestSecurityCode", "000000").Return("654321")

	var gotPasscode string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPasscode = r.Header.Get(SHIB_DUO_PASSCODE)
		_, _ = w.Write(body)
	}))
	defer ts.Close()

	c, err := New(&cfg.IDPAccount{MFA: "passcode"})
	require.NoError(t, err)
	_, err = c.Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.NoError(t, err)
	assert.Equal(t, "654321", gotPasscode)
	pr.Mock.AssertExpectations(t)
}

func TestAuthenticate_NonSuccessStatusCode(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer ts.Close()

	c, err := New(&cfg.IDPAccount{MFA: "auto"})
	require.NoError(t, err)
	out, _ := c.Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "bad"})
	assert.Empty(t, out)
}

func TestAuthenticate_BadXML(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<not-closed"))
	}))
	defer ts.Close()

	c, err := New(&cfg.IDPAccount{MFA: "auto"})
	require.NoError(t, err)
	_, err = c.Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.Error(t, err)
}

func TestAuthenticate_IDPFailureStatus(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/" xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"><S:Body><saml2p:Response><saml2p:Status><saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"/></saml2p:Status></saml2p:Response></S:Body></S:Envelope>`))
	}))
	defer ts.Close()

	c, err := New(&cfg.IDPAccount{MFA: "auto"})
	require.NoError(t, err)
	_, err = c.Authenticate(&creds.LoginDetails{URL: ts.URL, Username: "u", Password: "p"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "AuthnFailed")
}

func TestExtractAssertion_Errors(t *testing.T) {
	cases := map[string]string{
		"empty":       "",
		"no status":   `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body/></S:Envelope>`,
		"bad xml":     "<a><b></a>",
		"not success": `<r xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"><saml2p:StatusCode Value="x"/></r>`,
		"no response": `<r xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"><saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></r>`,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := extractAssertion(strings.NewReader(doc))
			require.Error(t, err)
		})
	}
}

func TestAuthnRequest_DefaultTarget(t *testing.T) {
	r, err := authnRequest("urn:x", "")
	require.NoError(t, err)
	b := make([]byte, 4096)
	n, _ := r.Read(b)
	assert.Contains(t, string(b[:n]), "https://signin.aws.amazon.com/saml")
}
