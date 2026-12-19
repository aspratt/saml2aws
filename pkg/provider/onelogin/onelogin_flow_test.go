package onelogin_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/mocks"
	"github.com/versent/saml2aws/v2/pkg/cfg"
	"github.com/versent/saml2aws/v2/pkg/creds"
	"github.com/versent/saml2aws/v2/pkg/prompter"
	"github.com/versent/saml2aws/v2/pkg/provider/onelogin"
)

type flowServer struct {
	assertion func(w http.ResponseWriter)
	verify    func(w http.ResponseWriter, n int32)
	verifyHit int32
}

func (f *flowServer) start(t *testing.T) *httptest.Server {
	t.Helper()
	svr := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/auth/oauth2/v2/token"):
			_, _ = w.Write([]byte(`{"access_token":"tok"}`))
		case strings.HasPrefix(r.URL.Path, "/api/2/saml_assertion/verify_factor"):
			n := atomic.AddInt32(&f.verifyHit, 1)
			f.verify(w, n)
		case strings.HasPrefix(r.URL.Path, "/api/2/saml_assertion"):
			f.assertion(w)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(svr.Close)
	return svr
}

func flowClient(t *testing.T, svr *httptest.Server, mfa string) (*onelogin.Client, *creds.LoginDetails) {
	t.Helper()
	acct := cfg.NewIDPAccount()
	acct.URL = svr.URL
	acct.MFA = mfa
	acct.SkipVerify = true
	oc, err := onelogin.New(acct)
	require.NoError(t, err)
	return oc, &creds.LoginDetails{Username: "u@example.com", Password: "pw", URL: svr.URL}
}

func useMockPrompter(t *testing.T) *mocks.Prompter {
	t.Helper()
	old := prompter.ActivePrompter
	pr := &mocks.Prompter{}
	prompter.SetPrompter(pr)
	t.Cleanup(func() { prompter.SetPrompter(old) })
	return pr
}

func writeBody(body string) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) { _, _ = w.Write([]byte(body)) }
}

func mfaRequired(devices string) func(w http.ResponseWriter) {
	return writeBody(`{"message":"MFA is required for this user","state_token":"st","devices":` + devices + `}`)
}

func TestFlowAuthenticateErrors(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		handler func(w http.ResponseWriter)
		wantErr string
	}{
		{"bad url", "http://[::1", nil, "error building providerURL"},
		{"http error", "", func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"nope"}`))
		}, "HTTP 401: nope"},
		{"unexpected message", "", writeBody(`{"message":"weird"}`), "unexpected SAML assertion response"},
		{"array data", "", writeBody(`{"message":"Success","data":["a"]}`), "invalid SAML assertion returned"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &flowServer{assertion: tt.handler}
			svr := f.start(t)
			oc, ld := flowClient(t, svr, "")
			if tt.url != "" {
				ld.URL = tt.url
			}
			_, err := oc.Authenticate(ld)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestFlowAuthenticateServerDown(t *testing.T) {
	f := &flowServer{}
	svr := f.start(t)
	oc, ld := flowClient(t, svr, "")
	svr.Close()
	_, err := oc.Authenticate(ld)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to generate oauth token")
}

func TestFlowSMS(t *testing.T) {
	var verifyCalls int32
	f := &flowServer{
		assertion: mfaRequired(`[{"device_type":"OneLogin SMS","device_id":7}]`),
		verify: func(w http.ResponseWriter, n int32) {
			atomic.StoreInt32(&verifyCalls, n)
			if n == 1 {
				_, _ = w.Write([]byte(`{"message":"Success","status":{"error":false}}`))
				return
			}
			_, _ = w.Write([]byte(`{"message":"Success","data":"saml-sms"}`))
		},
	}
	svr := f.start(t)
	pr := useMockPrompter(t)
	pr.On("StringRequired", "Enter verification code").Return("111222")
	oc, ld := flowClient(t, svr, "")
	got, err := oc.Authenticate(ld)
	require.NoError(t, err)
	assert.Equal(t, "saml-sms", got)
	assert.EqualValues(t, 2, atomic.LoadInt32(&verifyCalls))
	pr.AssertExpectations(t)
}

func TestFlowSMSSendError(t *testing.T) {
	f := &flowServer{
		assertion: mfaRequired(`[{"device_type":"OneLogin SMS","device_id":7}]`),
		verify: func(w http.ResponseWriter, _ int32) {
			_, _ = w.Write([]byte(`{"message":"sms failed","status":{"error":true}}`))
		},
	}
	svr := f.start(t)
	useMockPrompter(t)
	oc, ld := flowClient(t, svr, "")
	_, err := oc.Authenticate(ld)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sms failed")
}

func TestFlowCodeRejected(t *testing.T) {
	for _, dev := range []string{"Google Authenticator", "Duo Duo Security", "Yubico YubiKey"} {
		t.Run(dev, func(t *testing.T) {
			f := &flowServer{
				assertion: mfaRequired(`[{"device_type":"` + dev + `","device_id":1}]`),
				verify: func(w http.ResponseWriter, _ int32) {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"message":"bad code"}`))
				},
			}
			svr := f.start(t)
			pr := useMockPrompter(t)
			pr.On("StringRequired", "Enter verification code").Return("000000")
			oc, ld := flowClient(t, svr, "")
			_, err := oc.Authenticate(ld)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "HTTP 400: bad code")
		})
	}
}

func TestFlowDuoSuccess(t *testing.T) {
	f := &flowServer{
		assertion: mfaRequired(`[{"device_type":"Duo Duo Security","device_id":3}]`),
		verify: func(w http.ResponseWriter, _ int32) {
			_, _ = w.Write([]byte(`{"message":"Success","data":"saml-duo"}`))
		},
	}
	svr := f.start(t)
	pr := useMockPrompter(t)
	pr.On("StringRequired", "Enter verification code").Return("999")
	oc, ld := flowClient(t, svr, "")
	got, err := oc.Authenticate(ld)
	require.NoError(t, err)
	assert.Equal(t, "saml-duo", got)
}

func TestFlowUnsupportedDevice(t *testing.T) {
	f := &flowServer{assertion: mfaRequired(`[{"device_type":"Carrier Pigeon","device_id":1}]`)}
	svr := f.start(t)
	useMockPrompter(t)
	oc, ld := flowClient(t, svr, "")
	_, err := oc.Authenticate(ld)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported mfa provider")
}

func TestFlowNoDevices(t *testing.T) {
	f := &flowServer{assertion: mfaRequired(`[]`)}
	svr := f.start(t)
	useMockPrompter(t)
	oc, ld := flowClient(t, svr, "")
	_, err := oc.Authenticate(ld)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported mfa provider")
}

func TestFlowChooseAmongMultipleDevices(t *testing.T) {
	f := &flowServer{
		assertion: mfaRequired(`[{"device_type":"Carrier Pigeon","device_id":1},{"device_type":"Google Authenticator","device_id":2},{"device_type":"Google Authenticator","device_id":3}]`),
		verify: func(w http.ResponseWriter, _ int32) {
			_, _ = w.Write([]byte(`{"message":"Success","data":"saml-chosen"}`))
		},
	}
	svr := f.start(t)
	pr := useMockPrompter(t)
	pr.On("Choose", "Select which MFA option to use", []string{"UNSUPPORTED: Carrier Pigeon", "TOTP", "TOTP1"}).Return(2)
	pr.On("StringRequired", "Enter verification code").Return("123456")
	oc, ld := flowClient(t, svr, "")
	got, err := oc.Authenticate(ld)
	require.NoError(t, err)
	assert.Equal(t, "saml-chosen", got)
	pr.AssertExpectations(t)
}

func TestFlowPreselectedMFA(t *testing.T) {
	f := &flowServer{
		assertion: mfaRequired(`[{"device_type":"Google Authenticator","device_id":1},{"device_type":"Google Authenticator","device_id":2}]`),
		verify: func(w http.ResponseWriter, _ int32) {
			_, _ = w.Write([]byte(`{"message":"Success","data":"saml-pre"}`))
		},
	}
	svr := f.start(t)
	pr := useMockPrompter(t)
	oc, ld := flowClient(t, svr, "TOTP1")
	ld.MFAToken = "424242"
	got, err := oc.Authenticate(ld)
	require.NoError(t, err)
	assert.Equal(t, "saml-pre", got)
	pr.AssertNotCalled(t, "Choose")
	pr.AssertNotCalled(t, "StringRequired", "Enter verification code")
}

func protectFlow(verify func(w http.ResponseWriter, n int32)) *flowServer {
	return &flowServer{
		assertion: mfaRequired(`[{"device_type":"OneLogin Protect","device_id":5}]`),
		verify:    verify,
	}
}

func TestFlowProtectApproved(t *testing.T) {
	f := protectFlow(func(w http.ResponseWriter, _ int32) {
		_, _ = w.Write([]byte(`{"message":"Success","data":"saml-olp"}`))
	})
	svr := f.start(t)
	useMockPrompter(t)
	oc, ld := flowClient(t, svr, "")
	got, err := oc.Authenticate(ld)
	require.NoError(t, err)
	assert.Equal(t, "saml-olp", got)
}

func TestFlowProtectPendingThenApproved(t *testing.T) {
	f := protectFlow(func(w http.ResponseWriter, n int32) {
		if n == 1 {
			_, _ = w.Write([]byte(`{"message":"Authentication pending on OneLogin Protect"}`))
			return
		}
		_, _ = w.Write([]byte(`{"message":"Success","data":"saml-olp2"}`))
	})
	svr := f.start(t)
	useMockPrompter(t)
	oc, ld := flowClient(t, svr, "")
	got, err := oc.Authenticate(ld)
	require.NoError(t, err)
	assert.Equal(t, "saml-olp2", got)
	assert.EqualValues(t, 2, atomic.LoadInt32(&f.verifyHit))
}

func TestFlowProtectErrors(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		body    string
		wantErr string
	}{
		{"http error", http.StatusForbidden, `{"message":"denied"}`, "HTTP 403: denied"},
		{"unknown message", http.StatusOK, `{"message":"Rejected by user"}`, "HTTP 200: Rejected by user"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := protectFlow(func(w http.ResponseWriter, _ int32) {
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			})
			svr := f.start(t)
			useMockPrompter(t)
			oc, ld := flowClient(t, svr, "")
			_, err := oc.Authenticate(ld)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestFlowNewDefaultAccount(t *testing.T) {
	acct := cfg.NewIDPAccount()
	acct.SkipVerify = true
	oc, err := onelogin.New(acct)
	require.NoError(t, err)
	assert.NotNil(t, oc.Client)
}
