package pingone

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/require"

	"github.com/versent/saml2aws/v2/pkg/cfg"
	"github.com/versent/saml2aws/v2/pkg/creds"
)

var docTests = []struct {
	fn       func(*goquery.Document) bool
	file     string
	expected bool
}{
	{docIsFormSelectDevice, "example/selectdevice.html", true},
	{docIsFormDeviceProfiling, "example/deviceprofiling.html", true},
	{docIsFormDeviceProfiling, "example/selectdevice.html", false},
	{docIsFormDeviceProfiling, "example/selectdevicebutton.html", false},
	{docIsFormSelectDevice, "example/deviceprofiling.html", false},
}

func TestMakeAbsoluteURL(t *testing.T) {
	url1, _ := makeAbsoluteURL("/pingid/ppm/devices", "https://authentication.pingone.com")
	url2, _ := makeAbsoluteURL("/pingid/ppm/devices", "https://authentication.pingone.com/")
	url3, _ := makeAbsoluteURL("https://authentication.pingone.com/pingid/ppm/devices", "https://authentication.pingone.com/")

	require.Equal(t, url1, "https://authentication.pingone.com/pingid/ppm/devices")
	require.Equal(t, url2, "https://authentication.pingone.com/pingid/ppm/devices")
	require.Equal(t, url3, "https://authentication.pingone.com/pingid/ppm/devices")
}

func TestDocTypes(t *testing.T) {
	for _, tt := range docTests {
		data, err := os.ReadFile(tt.file)
		require.Nil(t, err)

		doc, err := goquery.NewDocumentFromReader(bytes.NewReader(data))
		require.Nil(t, err)

		if tt.fn(doc) != tt.expected {
			t.Errorf("expect doc check of %v to be %v", tt.file, tt.expected)
		}
	}
}

var deviceNameTests = []struct {
	file     string
	expected map[string]string
}{
	{"example/selectdevice.html", map[string]string{"iPhone": "3270134077889335000", "Android": "3964291169487703000"}},
	{"example/selectdevicebutton.html", map[string]string{"iPhone": "3270134077889335000", "Android": "3964291169487703000"}},
}

func TestFindDeviceMap(t *testing.T) {
	for _, tt := range deviceNameTests {
		data, err := os.ReadFile(tt.file)
		require.Nil(t, err)

		doc, err := goquery.NewDocumentFromReader(bytes.NewReader(data))
		require.Nil(t, err)

		deviceMap := findDeviceMap(doc)

		eq := reflect.DeepEqual(deviceMap, tt.expected)

		if eq != true {
			t.Errorf("expected deviceMap %v to be %v", deviceMap, tt.expected)
		}
	}
}

func TestAuthenticateDeviceProfiling(t *testing.T) {
	profileForm, err := os.ReadFile("example/deviceprofiling.html")
	require.Nil(t, err)

	posted := make(chan url.Values, 1)
	var ts *httptest.Server
	ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			// makeBaseURL drops the port, so serve an absolute action for the test server
			_, _ = w.Write(bytes.ReplaceAll(profileForm, []byte(`action="/`), []byte(`action="`+ts.URL+`/`)))
		case "/as/device-profile/resume":
			if r.Method != http.MethodPost || r.ParseForm() != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			posted <- r.PostForm
			samlResponse := base64.StdEncoding.EncodeToString([]byte("<samlp:Response/>"))
			_, _ = fmt.Fprintf(w, `<html><body><form method="post" action="%s/saml"><input type="hidden" name="SAMLResponse" value="%s"/></form></body></html>`, ts.URL, samlResponse)
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer ts.Close()

	idpAccount := &cfg.IDPAccount{SkipVerify: true, TargetURL: ts.URL + "/saml"}
	ac, err := New(idpAccount)
	require.Nil(t, err)

	got, err := ac.Authenticate(&creds.LoginDetails{URL: ts.URL + "/start", Username: "user", Password: "pass"})
	require.Nil(t, err)
	require.Equal(t, base64.StdEncoding.EncodeToString([]byte("<samlp:Response/>")), got)

	form := <-posted
	require.Equal(t, "00000000-0000-0000-0000-000000000000", form.Get("flowId"))
	require.Equal(t, "e30=", form.Get("deviceProfile"))
}
