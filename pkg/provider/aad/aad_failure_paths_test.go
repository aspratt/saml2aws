package aad

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"text/template"

	"github.com/stretchr/testify/require"
)

// writeCmsiInterrupt serves the generated KmsiInterrupt fixture with the page id
// renamed, which is the only difference between the KMSI and CMSI interrupt pages.
func writeCmsiInterrupt(t *testing.T, w http.ResponseWriter, r *http.Request, variableFixture FixtureData) {
	t.Helper()
	raw, err := os.ReadFile("testdata/KmsiInterrupt.html")
	require.Nil(t, err)
	tpl, err := template.New("cmsi").Parse(string(bytes.ReplaceAll(raw, []byte("Kmsi"), []byte("Cmsi"))))
	require.Nil(t, err)
	var out bytes.Buffer
	require.Nil(t, tpl.Execute(&out, responseFixtures(r.Host, variableFixture)))
	_, _ = w.Write(out.Bytes())
}

func writeInterrupt(t *testing.T, w http.ResponseWriter, r *http.Request, page string, variableFixture FixtureData) {
	t.Helper()
	if page == "CmsiInterrupt.html" {
		writeCmsiInterrupt(t, w, r, variableFixture)
		return
	}
	writeFixtureBytes(t, w, r, page, variableFixture)
}

// loginServer serves the shared sign-in steps, then hands /defaultLogin to the
// supplied handler so each test controls only the page under test.
func loginServer(t *testing.T, afterLogin func(w http.ResponseWriter, r *http.Request), extra map[string]http.HandlerFunc) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h, ok := extra[r.URL.Path]; ok {
			h(w, r)
			return
		}
		switch r.URL.Path {
		case "/index", "/applications/redirecttofederatedapplication.aspx":
			writeFixtureBytes(t, w, r, "ConvergedSignIn.html", FixtureData{
				UrlPost:              "/defaultLogin",
				UrlGetCredentialType: "/getCredentialType",
			})
		case "/getCredentialType":
			writeFixtureBytes(t, w, r, "GetCredentialType_default.json", FixtureData{})
		case "/defaultLogin":
			afterLogin(w, r)
		case "/hForm":
			writeFixtureBytes(t, w, r, "HiddenForm.html", FixtureData{UrlHiddenForm: "/sRequest"})
		case "/sRequest":
			writeFixtureBytes(t, w, r, "SAMLRequest.html", FixtureData{UrlSamlRequest: "/sResponse?SAMLRequest=ExampleValue"})
		case "/sResponse":
			writeFixtureBytes(t, w, r, "SAMLResponse.html", FixtureData{})
		default:
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		}
	}))
}

func Test_Authenticate_CmsiInterrupt(t *testing.T) {
	fixtureData := genFixtureData()
	forms := make(chan url.Values, 1)
	ts := loginServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeCmsiInterrupt(t, w, r, FixtureData{UrlPost: "/cmsi"})
	}, map[string]http.HandlerFunc{
		"/cmsi": func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.ParseForm() != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			forms <- r.PostForm
			writeFixtureBytes(t, w, r, "KmsiInterrupt.html", FixtureData{UrlPost: "/hForm"})
		},
	})
	defer ts.Close()

	ac, loginDetails := setupTestClient(t, ts)
	got, err := ac.Authenticate(loginDetails)
	require.NoError(t, err)
	require.NotEmpty(t, got)

	form := <-forms
	require.Equal(t, "true", form.Get("ContinueAuth"))
	require.Equal(t, fixtureData.Ctx, form.Get("ctx"))
	require.Equal(t, fixtureData.SFT, form.Get("flowToken"))
	require.NotEmpty(t, form.Get("canary"))
	require.Equal(t, fixtureData.SessionId, form.Get("hpgrequestid"))
}

func Test_Authenticate_ProofUpFailurePaths(t *testing.T) {
	t.Run("other error codes are not skipped even when a skip URL is present", func(t *testing.T) {
		skipped := make(chan struct{}, 1)
		ts := loginServer(t, func(w http.ResponseWriter, r *http.Request) {
			writeFixtureBytes(t, w, r, "ConvergedProofUpRedirect.html", FixtureData{
				SErrorCode:             "50126",
				UrlProcessAuth:         "/skipMfaRegistration",
				UrlSkipMfaRegistration: "/skipMfaRegistration",
			})
		}, map[string]http.HandlerFunc{
			"/skipMfaRegistration": func(w http.ResponseWriter, r *http.Request) {
				skipped <- struct{}{}
				http.Error(w, "unexpected", http.StatusBadRequest)
			},
		})
		defer ts.Close()

		ac, loginDetails := setupTestClient(t, ts)
		_, err := ac.Authenticate(loginDetails)
		require.Error(t, err)
		require.Contains(t, err.Error(), "login error 50126")
		require.Empty(t, skipped)
	})

	t.Run("no skip URL returns an error instead of looping on the same page", func(t *testing.T) {
		requests := 0
		ts := loginServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests++
			if requests > 3 {
				http.Error(w, "loop", http.StatusInternalServerError)
				return
			}
			writeFixtureBytes(t, w, r, "ConvergedProofUpRedirect.html", FixtureData{SErrorCode: "50058"})
		}, nil)
		defer ts.Close()

		ac, loginDetails := setupTestClient(t, ts)
		_, err := ac.Authenticate(loginDetails)
		require.Error(t, err)
		require.Contains(t, err.Error(), "skip MFA not possible")
	})
}

func Test_Authenticate_PasswordExpired(t *testing.T) {
	for _, page := range []string{"KmsiInterrupt.html", "CmsiInterrupt.html"} {
		t.Run(page, func(t *testing.T) {
			posted := false
			ts := loginServer(t, func(w http.ResponseWriter, r *http.Request) {
				writeInterrupt(t, w, r, page, FixtureData{UrlPost: "/common/SSPR/End"})
			}, map[string]http.HandlerFunc{
				"/common/SSPR/End": func(w http.ResponseWriter, r *http.Request) {
					posted = true
					http.Error(w, "unexpected", http.StatusBadRequest)
				},
			})
			defer ts.Close()

			ac, loginDetails := setupTestClient(t, ts)
			_, err := ac.Authenticate(loginDetails)
			require.ErrorIs(t, err, errPasswordExpired)
			require.False(t, posted, "must not post on to the password reset URL")
		})
	}

	t.Run("unrecognised page", func(t *testing.T) {
		ts := loginServer(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `<html><script>//<![CDATA[
$Config={"pgid":"ConvergedChangePassword","urlPost":"/common/SSPR/End"};
//]]></script></html>`)
		}, nil)
		defer ts.Close()

		ac, loginDetails := setupTestClient(t, ts)
		_, err := ac.Authenticate(loginDetails)
		require.ErrorIs(t, err, errPasswordExpired)
	})
}
