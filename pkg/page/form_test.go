package page

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/require"
	"github.com/versent/saml2aws/v2/pkg/provider"
)

func TestNewFormFromDocument(t *testing.T) {
	data, err := os.ReadFile("example/multi-form.html")
	require.Nil(t, err)

	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(data))
	require.Nil(t, err)

	// assert the default behavior is to extract the first form with an action
	form, err := NewFormFromDocument(doc, "")
	require.Nil(t, err)
	require.Equal(t, "/form_b", form.URL)
	require.Equal(t, url.Values{"b1": []string{"rock"}, "b2": []string{"paper"}}, *form.Values)

	// assert we can provide a specific form filter
	form, err = NewFormFromDocument(doc, "#c")
	require.Nil(t, err)
	require.Equal(t, "/form_c", form.URL)
	require.Equal(t, url.Values{"c1": []string{"now"}}, *form.Values)
}

func docFromString(t *testing.T, html, pageURL string) *goquery.Document {
	t.Helper()
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	require.NoError(t, err)
	u, err := url.Parse(pageURL)
	require.NoError(t, err)
	doc.Url = u
	return doc
}

func TestNewFormFromDocumentDefaultsAndAttributes(t *testing.T) {
	t.Run("method defaults to POST and is upper-cased when given", func(t *testing.T) {
		doc := docFromString(t, `<form action="/a"><input name="x" value="1"></form>`, "https://idp.example/page")
		form, err := NewFormFromDocument(doc, "")
		require.NoError(t, err)
		require.Equal(t, "POST", form.Method)

		doc = docFromString(t, `<form action="/a" method="get"></form>`, "https://idp.example/page")
		form, err = NewFormFromDocument(doc, "")
		require.NoError(t, err)
		require.Equal(t, "GET", form.Method)
	})

	t.Run("missing action falls back to the document URL with a custom filter", func(t *testing.T) {
		doc := docFromString(t, `<form id="f"><input name="x" value="1"></form>`, "https://idp.example/page")
		form, err := NewFormFromDocument(doc, "#f")
		require.NoError(t, err)
		require.Equal(t, "https://idp.example/page", form.URL)
	})

	t.Run("inputs without a name or a value are skipped", func(t *testing.T) {
		doc := docFromString(t, `<form action="/a">
			<input name="keep" value="v">
			<input value="no-name">
			<input name="no-value">
			<input name="dup" value="1"><input name="dup" value="2">
		</form>`, "https://idp.example/")
		form, err := NewFormFromDocument(doc, "")
		require.NoError(t, err)
		require.Equal(t, url.Values{"keep": {"v"}, "dup": {"1", "2"}}, *form.Values)
	})

	t.Run("no matching form is an error", func(t *testing.T) {
		doc := docFromString(t, `<div>none</div><form><input name="x" value="1"></form>`, "https://idp.example/")
		_, err := NewFormFromDocument(doc, "")
		require.EqualError(t, err, "could not find form")
		_, err = NewFormFromDocument(doc, "#missing")
		require.EqualError(t, err, "could not find form")
	})
}

func TestNewFormFromResponse(t *testing.T) {
	res := &http.Response{Body: io.NopCloser(strings.NewReader(`<form action="/post"><input name="SAMLResponse" value="abc"></form>`))}
	// goquery documents built from a reader have no URL, but this form has an action so it is not needed.
	form, err := NewFormFromResponse(res, "")
	require.NoError(t, err)
	require.Equal(t, "/post", form.URL)
	require.Equal(t, "abc", form.Values.Get("SAMLResponse"))
}

func TestFormBuildRequest(t *testing.T) {
	form := &Form{URL: "https://idp.example/post", Method: "POST", Values: &url.Values{"a": {"1 2"}, "b": {"&"}}}
	req, err := form.BuildRequest()
	require.NoError(t, err)
	require.Equal(t, "POST", req.Method)
	require.Equal(t, "https://idp.example/post", req.URL.String())
	require.Equal(t, "application/x-www-form-urlencoded", req.Header.Get("Content-Type"))
	body, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	require.Equal(t, "a=1+2&b=%26", string(body))

	bad := &Form{URL: "https://idp.example/post", Method: "BAD METHOD", Values: &url.Values{}}
	_, err = bad.BuildRequest()
	require.ErrorContains(t, err, "error building request")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFormSubmit(t *testing.T) {
	var gotBody, gotCT string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody, gotCT = string(b), r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(srv.Close)

	client, err := provider.NewHTTPClient(http.DefaultTransport, &provider.HTTPClientOptions{})
	require.NoError(t, err)

	form := &Form{URL: srv.URL, Method: "POST", Values: &url.Values{"k": {"v"}}}
	res, err := form.Submit(client)
	require.NoError(t, err)
	t.Cleanup(func() { _ = res.Body.Close() })
	require.Equal(t, http.StatusAccepted, res.StatusCode)
	require.Equal(t, "k=v", gotBody)
	require.Equal(t, "application/x-www-form-urlencoded", gotCT)

	t.Run("transport failure is wrapped", func(t *testing.T) {
		failing, err := provider.NewHTTPClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("boom")
		}), &provider.HTTPClientOptions{})
		require.NoError(t, err)
		_, err = form.Submit(failing)
		require.ErrorContains(t, err, "error submitting form")
		require.ErrorContains(t, err, "boom")
	})

	t.Run("bad request is wrapped", func(t *testing.T) {
		bad := &Form{URL: srv.URL, Method: "BAD METHOD", Values: &url.Values{}}
		_, err := bad.Submit(client)
		require.ErrorContains(t, err, "error building request")
	})
}
