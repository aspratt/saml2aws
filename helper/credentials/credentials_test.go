package credentials

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/pkg/creds"
)

// fakeHelper is an in-memory Helper that records the keys it was asked for.
type fakeHelper struct {
	store    map[string]*Credentials
	getCalls []string
	added    []*Credentials
	addErr   error
	supports bool
}

func newFakeHelper() *fakeHelper {
	return &fakeHelper{store: map[string]*Credentials{}}
}

func (f *fakeHelper) Add(c *Credentials) error {
	if f.addErr != nil {
		return f.addErr
	}
	f.added = append(f.added, c)
	f.store[c.ServerURL] = c
	return nil
}

func (f *fakeHelper) Delete(serverURL string) error {
	delete(f.store, serverURL)
	return nil
}

func (f *fakeHelper) Get(serverURL string) (string, string, error) {
	f.getCalls = append(f.getCalls, serverURL)
	c, ok := f.store[serverURL]
	if !ok {
		return "", "", ErrCredentialsNotFound
	}
	return c.Username, c.Secret, nil
}

func (f *fakeHelper) SupportsCredentialStorage() bool { return f.supports }

func useHelper(t *testing.T, h Helper) {
	t.Helper()
	prev := CurrentHelper
	CurrentHelper = h
	t.Cleanup(func() { CurrentHelper = prev })
}

func TestDefaultHelper(t *testing.T) {
	h := &defaultHelper{}
	require.NoError(t, h.Add(&Credentials{}))
	require.NoError(t, h.Delete("x"))
	require.False(t, h.SupportsCredentialStorage())
	u, s, err := h.Get("x")
	require.Empty(t, u)
	require.Empty(t, s)
	require.True(t, IsErrCredentialsNotFound(err))
}

func TestIsErrCredentialsNotFound(t *testing.T) {
	require.True(t, IsErrCredentialsNotFound(ErrCredentialsNotFound))
	require.False(t, IsErrCredentialsNotFound(errors.New("other")))
	require.False(t, IsErrCredentialsNotFound(nil))
}

func TestSaveAndSupportsStorage(t *testing.T) {
	f := newFakeHelper()
	useHelper(t, f)

	require.False(t, SupportsStorage())
	f.supports = true
	require.True(t, SupportsStorage())

	require.NoError(t, SaveCredentials("https://idp", "alice", "pw"))
	require.Len(t, f.added, 1)
	require.Equal(t, Credentials{ServerURL: "https://idp", Username: "alice", Secret: "pw"}, *f.added[0])

	f.addErr = errors.New("keychain locked")
	require.EqualError(t, SaveCredentials("u", "a", "p"), "keychain locked")
}

func TestLookupCredentials(t *testing.T) {
	const url = "https://idp.example.com"

	t.Run("not found propagates and leaves details untouched", func(t *testing.T) {
		useHelper(t, newFakeHelper())
		ld := &creds.LoginDetails{URL: url, Username: "keep"}
		err := LookupCredentials(ld, "KeyCloak")
		require.True(t, IsErrCredentialsNotFound(err))
		require.Equal(t, "keep", ld.Username)
		require.Empty(t, ld.Password)
	})

	t.Run("generic provider only reads the base key", func(t *testing.T) {
		f := newFakeHelper()
		f.store[url] = &Credentials{Username: "alice", Secret: "pw"}
		useHelper(t, f)
		ld := &creds.LoginDetails{URL: url}
		require.NoError(t, LookupCredentials(ld, "KeyCloak"))
		require.Equal(t, "alice", ld.Username)
		require.Equal(t, "pw", ld.Password)
		require.Equal(t, []string{url}, f.getCalls)
	})

	t.Run("okta loads the session cookie when present", func(t *testing.T) {
		f := newFakeHelper()
		f.store[url] = &Credentials{Username: "alice", Secret: "pw"}
		f.store[url+"/sessionCookie"] = &Credentials{Username: "sid", Secret: "cookie-value"}
		useHelper(t, f)
		ld := &creds.LoginDetails{URL: url}
		require.NoError(t, LookupCredentials(ld, "Okta"))
		require.Equal(t, "cookie-value", ld.OktaSessionCookie)
	})

	t.Run("okta without a stored cookie is not an error", func(t *testing.T) {
		f := newFakeHelper()
		f.store[url] = &Credentials{Username: "alice", Secret: "pw"}
		useHelper(t, f)
		ld := &creds.LoginDetails{URL: url}
		require.NoError(t, LookupCredentials(ld, "Okta"))
		require.Empty(t, ld.OktaSessionCookie)
	})

	t.Run("onelogin requires the oauth client credentials", func(t *testing.T) {
		f := newFakeHelper()
		f.store[url] = &Credentials{Username: "alice", Secret: "pw"}
		useHelper(t, f)
		ld := &creds.LoginDetails{URL: url}
		err := LookupCredentials(ld, "OneLogin")
		require.True(t, IsErrCredentialsNotFound(err))

		// The lookup key is built with path.Join, which collapses the "//" after
		// the scheme. Pin the key the code really uses so a change is noticed.
		f.store["https:/idp.example.com/auth/oauth2/v2/token"] = &Credentials{Username: "cid", Secret: "csecret"}
		require.NoError(t, LookupCredentials(ld, "OneLogin"))
		require.Equal(t, "cid", ld.ClientID)
		require.Equal(t, "csecret", ld.ClientSecret)
	})
}
