package prompter

import (
	"io"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// withNonTerminalStdio points stdin at an already closed pipe and the survey
// output at a temp file, so no prompt can block and nothing reaches the real
// terminal. Survey cannot read an answer from a non-terminal, which makes each
// prompt fall through to its error path.
func withNonTerminalStdio(t *testing.T) *os.File {
	t.Helper()

	r, w, err := os.Pipe()
	require.NoError(t, err)
	require.NoError(t, w.Close())

	out, err := os.CreateTemp(t.TempDir(), "survey-out")
	require.NoError(t, err)

	prevIn, prevOut := os.Stdin, outputWriter
	os.Stdin = r
	SetOutputWriter(out)
	t.Cleanup(func() {
		os.Stdin = prevIn
		SetOutputWriter(prevOut)
		_ = r.Close()
		_ = out.Close()
	})
	return out
}

func runWithTimeout(t *testing.T, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("prompt blocked")
	}
}

func TestSetOutputWriter(t *testing.T) {
	prev := outputWriter
	t.Cleanup(func() { SetOutputWriter(prev) })

	f, err := os.CreateTemp(t.TempDir(), "w")
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	SetOutputWriter(f)
	assert.Same(t, f, outputWriter)
}

func TestNewCliIsTheDefaultActivePrompter(t *testing.T) {
	assert.IsType(t, &CliPrompter{}, NewCli())
	assert.IsType(t, &CliPrompter{}, ActivePrompter)
}

func TestCliPrompterFallsBackWhenInputIsNotATerminal(t *testing.T) {
	withNonTerminalStdio(t)
	cli := NewCli()
	options := []string{"a", "b"}

	runWithTimeout(t, func() {
		assert.Equal(t, "", cli.RequestSecurityCode("123456"))
		assert.Equal(t, "", cli.String("name", "dflt"))
		assert.Equal(t, "", cli.StringRequired("name"))
		assert.Equal(t, "", cli.Password("pass"))
		// With no selection made Choose reports the first option.
		assert.Equal(t, 0, cli.Choose("pick", options))

		got, err := cli.ChooseWithDefault("pick", "b", options)
		assert.EqualError(t, err, "bad input")
		assert.Equal(t, "", got)
	})
}

func TestCliPrompterDisplayWritesLineToStderr(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	prev := os.Stderr
	os.Stderr = w
	t.Cleanup(func() { os.Stderr = prev })

	NewCli().Display("hello there")
	require.NoError(t, w.Close())
	os.Stderr = prev

	data, err := io.ReadAll(r)
	require.NoError(t, err)
	assert.Equal(t, "hello there\n", string(data))
}
