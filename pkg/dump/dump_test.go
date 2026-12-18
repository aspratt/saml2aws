package dump

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestContentEnable(t *testing.T) {
	cases := map[string]bool{
		"":      false,
		"true":  true,
		"false": false,
		"TRUE":  false,
		"1":     false,
	}
	for value, want := range cases {
		t.Run("DUMP_CONTENT="+value, func(t *testing.T) {
			t.Setenv("DUMP_CONTENT", value)
			require.Equal(t, want, ContentEnable())
		})
	}
}

func TestRequestString(t *testing.T) {
	newReq := func(t *testing.T) *http.Request {
		req, err := http.NewRequest("POST", "http://example.invalid/path?q=1", strings.NewReader("secret-body"))
		require.NoError(t, err)
		req.Header.Set("X-Test", "abc")
		return req
	}

	t.Run("body omitted by default", func(t *testing.T) {
		t.Setenv("DUMP_CONTENT", "")
		out := RequestString(newReq(t))
		require.Contains(t, out, "POST /path?q=1 HTTP/1.1")
		require.Contains(t, out, "X-Test: abc")
		require.NotContains(t, out, "secret-body")
	})

	t.Run("body included when enabled", func(t *testing.T) {
		t.Setenv("DUMP_CONTENT", "true")
		require.Contains(t, RequestString(newReq(t)), "secret-body")
	})

	t.Run("unsupported scheme returns empty string", func(t *testing.T) {
		req, err := http.NewRequest("GET", "ftp://example.invalid/", nil)
		require.NoError(t, err)
		require.Equal(t, "", RequestString(req))
	})
}

func TestResponseString(t *testing.T) {
	newRes := func() *http.Response {
		return &http.Response{
			Status:        "200 OK",
			StatusCode:    200,
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        http.Header{"X-Test": []string{"abc"}},
			Body:          io.NopCloser(strings.NewReader("response-body")),
			ContentLength: int64(len("response-body")),
		}
	}

	t.Run("body omitted by default", func(t *testing.T) {
		t.Setenv("DUMP_CONTENT", "")
		out := ResponseString(newRes())
		require.Contains(t, out, "HTTP/1.1 200 OK")
		require.Contains(t, out, "X-Test: abc")
		require.NotContains(t, out, "response-body")
	})

	t.Run("body included when enabled", func(t *testing.T) {
		t.Setenv("DUMP_CONTENT", "true")
		require.Contains(t, ResponseString(newRes()), "response-body")
	})
}
