package prompter

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// creates a fake runner so we can perform unit tests
type FakePinentryRunner struct {
	HasRun             bool
	FakeOutput         string
	FakePinentryOutput string
	PassedInput        string
}

func (f *FakePinentryRunner) Run(cmd string) (string, error) {
	f.PassedInput = cmd
	f.HasRun = true
	if f.FakeOutput != "" {
		return f.FakeOutput, nil
	}
	if f.FakePinentryOutput != "" {
		reader := strings.NewReader(f.FakePinentryOutput)
		return ParseResults(reader)
	}
	return f.FakeOutput, nil
}

// FakeDefaultPrompter is a Mock prompter
type FakeDefaultPrompter struct {
	CalledRequestSecurityCode bool
	CalledChoose              bool
	CalledChooseWithDefault   bool
	CalledString              bool
	CalledStringRequired      bool
	CalledPassword            bool
	CalledDisplay             bool
}

// all the functions to implement the Prompter interface
func (f *FakeDefaultPrompter) RequestSecurityCode(p string) string {
	f.CalledRequestSecurityCode = true
	return ""
}
func (f *FakeDefaultPrompter) Choose(p string, option []string) int {
	f.CalledChoose = true
	return 0
}
func (f *FakeDefaultPrompter) ChooseWithDefault(p string, d string, c []string) (string, error) {
	f.CalledChooseWithDefault = true
	return "", nil
}
func (f *FakeDefaultPrompter) String(p string, defaultValue string) string {
	f.CalledString = true
	return ""
}
func (f *FakeDefaultPrompter) StringRequired(p string) string {
	f.CalledStringRequired = true
	return ""
}
func (f *FakeDefaultPrompter) Password(p string) string {
	f.CalledPassword = true
	return ""
}
func (f *FakeDefaultPrompter) Display(p string) {
	f.CalledDisplay = true
}
func TestValidateAndSetPrompterShouldFailWithWrongInput(t *testing.T) {

	// backing up the current prompters for the other tests
	oldPrompter := ActivePrompter
	defer func() { ActivePrompter = oldPrompter }()

	errPrompts := []string{"abcde", "invalid", "prompt", "    ", "pinentryfake"}
	for _, errPrompt := range errPrompts {
		err := ValidateAndSetPrompter(errPrompt)
		assert.Error(t, err)
	}

}
func TestValidateAndSetPrompterShouldWorkWithInputForCli(t *testing.T) {

	// backing up the current prompters for the other tests
	oldPrompter := ActivePrompter
	defer func() { ActivePrompter = oldPrompter }()

	errPrompts := []string{"", "default", "survey"}
	for _, errPrompt := range errPrompts {
		err := ValidateAndSetPrompter(errPrompt)
		assert.NoError(t, err)
		assert.IsType(t, ActivePrompter, NewCli())
	}

}
func TestValidateAndSetPrompterShouldWorkWithInputForPinentry(t *testing.T) {

	// backing up the current prompters for the other tests
	oldPrompter := ActivePrompter
	defer func() { ActivePrompter = oldPrompter }()

	errPrompts := []string{"pinentry", "pinentry-tty", "pinentry-mac", "pinentry-gnome3"}
	for _, errPrompt := range errPrompts {
		err := ValidateAndSetPrompter(errPrompt)
		assert.NoError(t, err)
		assert.IsType(t, ActivePrompter, &PinentryPrompter{})
	}

}

func TestChecksPinentryPrompterDefault(t *testing.T) {
	p := &PinentryPrompter{}
	fakeDefaultPrompter := &FakeDefaultPrompter{}
	p.DefaultPrompter = fakeDefaultPrompter

	_ = p.Choose("random", []string{"1", "2"})
	assert.True(t, fakeDefaultPrompter.CalledChoose)

	_, _ = p.ChooseWithDefault("random", "random", []string{"1", "2"})
	assert.True(t, fakeDefaultPrompter.CalledChooseWithDefault)

	_ = p.String("random", "random")
	assert.True(t, fakeDefaultPrompter.CalledString)

	_ = p.StringRequired("random")
	assert.True(t, fakeDefaultPrompter.CalledStringRequired)

	_ = p.Password("random")
	assert.True(t, fakeDefaultPrompter.CalledPassword)

	p.Display("random")
	assert.True(t, fakeDefaultPrompter.CalledDisplay)
}

func TestChecksPinentryPrompterCallsPinentryForRequestSecurityCode(t *testing.T) {
	p := &PinentryPrompter{}
	runner := &FakePinentryRunner{}
	p.Runner = runner
	runner.FakeOutput = "random_code"
	pinentryOutput := p.RequestSecurityCode("000000")

	assert.True(t, runner.HasRun)
	assert.Equal(t, pinentryOutput, "random_code")
	assert.Equal(t, runner.PassedInput, "SETPROMPT Security token [000000]\nGETPIN\n")

}

func TestChecksPinentryPrompterReturnsRightCodeGivenFakePinentryOutput(t *testing.T) {
	p := &PinentryPrompter{}
	runner := &FakePinentryRunner{}
	p.Runner = runner
	runner.FakePinentryOutput = "OK This line should get ignored\nOK This line should too\nD 654321\nOK Final\n"
	pinentryOutput := p.RequestSecurityCode("000000")

	assert.True(t, runner.HasRun)
	assert.Equal(t, pinentryOutput, "654321")

}

func TestChecksPinentryPrompterReturnsNoCodeGivenErroneousFakePinentryOutput(t *testing.T) {
	p := &PinentryPrompter{}
	runner := &FakePinentryRunner{}
	p.Runner = runner
	runner.FakePinentryOutput = "OK This line should get ignored\nOK This line should too\nERR This is an error\nD 654321\nOK Final\n"
	pinentryOutput := p.RequestSecurityCode("000000")

	assert.True(t, runner.HasRun)
	assert.Equal(t, pinentryOutput, "")
}

func TestParseOutputShouldThrowError(t *testing.T) {

	input := strings.NewReader("OK Ignore this line\nERR This is an error\nD This result should be ignored\nOK this is irrelevant\n")
	output, err := ParseResults(input)

	assert.Error(t, err)
	assert.Equal(t, output, "")
}

func TestParseOutputShouldReturnCorrectOutput(t *testing.T) {

	input := strings.NewReader("OK Ignore this line\nD THISISTHERETURN\nOK this is irrelevant\n")
	output, err := ParseResults(input)

	assert.NoError(t, err)
	assert.Equal(t, output, "THISISTHERETURN")
}

// recordingPrompter records every call so dispatch through the package-level
// helpers can be asserted.
type recordingPrompter struct {
	calls []string
	args  []string
}

func (r *recordingPrompter) RequestSecurityCode(p string) string {
	r.calls, r.args = append(r.calls, "RequestSecurityCode"), append(r.args, p)
	return "code"
}
func (r *recordingPrompter) ChooseWithDefault(p, d string, o []string) (string, error) {
	r.calls, r.args = append(r.calls, "ChooseWithDefault"), append(r.args, d)
	return d, nil
}
func (r *recordingPrompter) Choose(p string, o []string) int {
	r.calls, r.args = append(r.calls, "Choose"), append(r.args, p)
	return 1
}
func (r *recordingPrompter) StringRequired(p string) string {
	r.calls, r.args = append(r.calls, "StringRequired"), append(r.args, p)
	return "req"
}
func (r *recordingPrompter) String(p, d string) string {
	r.calls, r.args = append(r.calls, "String"), append(r.args, d)
	return "str"
}
func (r *recordingPrompter) Password(p string) string {
	r.calls, r.args = append(r.calls, "Password"), append(r.args, p)
	return "pw"
}
func (r *recordingPrompter) Display(p string) {
	r.calls, r.args = append(r.calls, "Display"), append(r.args, p)
}

func useRecordingPrompter(t *testing.T) *recordingPrompter {
	t.Helper()
	prev := ActivePrompter
	rec := &recordingPrompter{}
	SetPrompter(rec)
	t.Cleanup(func() { SetPrompter(prev) })
	return rec
}

func TestPackageHelpersDispatchToActivePrompter(t *testing.T) {
	rec := useRecordingPrompter(t)

	assert.Equal(t, "code", RequestSecurityCode("123456"))
	assert.Equal(t, 1, Choose("pick", []string{"a", "b"}))
	assert.Equal(t, "req", StringRequired("name"))
	assert.Equal(t, "str", String("name", "dflt"))
	assert.Equal(t, "pw", Password("pass"))
	Display("hello")

	assert.Equal(t, []string{"RequestSecurityCode", "Choose", "StringRequired", "String", "Password", "Display"}, rec.calls)
	assert.Equal(t, []string{"123456", "pick", "name", "dflt", "pass", "hello"}, rec.args)
}

func TestChooseWithDefaultFillsEmptyDefaultFromFirstOption(t *testing.T) {
	rec := useRecordingPrompter(t)

	got, err := ChooseWithDefault("pick", "", []string{"first", "second"})
	assert.NoError(t, err)
	assert.Equal(t, "first", got)

	got, err = ChooseWithDefault("pick", "second", []string{"first", "second"})
	assert.NoError(t, err)
	assert.Equal(t, "second", got)

	// no options and no default is passed through unchanged
	got, err = ChooseWithDefault("pick", "", nil)
	assert.NoError(t, err)
	assert.Equal(t, "", got)

	assert.Equal(t, []string{"first", "second", ""}, rec.args)
}

func TestSetPrompterReplacesActive(t *testing.T) {
	prev := ActivePrompter
	t.Cleanup(func() { SetPrompter(prev) })
	fake := &FakeDefaultPrompter{}
	SetPrompter(fake)
	assert.Same(t, fake, ActivePrompter)
}

func TestValidateAndSetPrompterKeepsActiveForDefaults(t *testing.T) {
	rec := useRecordingPrompter(t)
	for _, name := range []string{"", "default", "survey"} {
		assert.NoError(t, ValidateAndSetPrompter(name))
		assert.Same(t, rec, ActivePrompter, "prompter %q must not replace the active prompter", name)
	}
}

func TestValidateAndSetPrompterErrorMessageAndNoChange(t *testing.T) {
	rec := useRecordingPrompter(t)
	err := ValidateAndSetPrompter("pinentryfake")
	assert.EqualError(t, err, "Prompter pinentryfake is not valid.")
	assert.Same(t, rec, ActivePrompter)
}

func TestPinentryPrompterSetsBinary(t *testing.T) {
	p := NewPinentryPrompter("pinentry-tty")
	runner, ok := p.Runner.(*RealPinentryRunner)
	assert.True(t, ok)
	assert.Equal(t, "pinentry-tty", runner.PinentryBin)
	assert.IsType(t, &CliPrompter{}, p.DefaultPrompter)
}

func TestPinentryRequestSecurityCodeSendsPromptCommand(t *testing.T) {
	runner := &FakePinentryRunner{FakeOutput: "654321"}
	p := &PinentryPrompter{Runner: runner, DefaultPrompter: &FakeDefaultPrompter{}}
	assert.Equal(t, "654321", p.RequestSecurityCode("000000"))
	assert.Equal(t, "SETPROMPT Security token [000000]\nGETPIN\n", runner.PassedInput)
}

type errRunner struct{}

func (errRunner) Run(string) (string, error) { return "", assert.AnError }

func TestPinentryRequestSecurityCodeRunnerErrorYieldsEmpty(t *testing.T) {
	p := &PinentryPrompter{Runner: errRunner{}, DefaultPrompter: &FakeDefaultPrompter{}}
	assert.Equal(t, "", p.RequestSecurityCode("000000"))
}

func TestParseResultsStopsAtFirstErrorAndKeepsLastData(t *testing.T) {
	out, err := ParseResults(strings.NewReader("OK ready\nD first\nD second\nOK\n"))
	assert.NoError(t, err)
	assert.Equal(t, "second", out)

	out, err = ParseResults(strings.NewReader("D partial\nERR 83886179 Operation cancelled <Pinentry>\n"))
	assert.EqualError(t, err, "Error while running pinentry: 83886179 Operation cancelled <Pinentry>")
	assert.Equal(t, "", out)

	out, err = ParseResults(strings.NewReader(""))
	assert.NoError(t, err)
	assert.Equal(t, "", out)
}

func TestRealPinentryRunnerRunRaceFree(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	dir := t.TempDir()

	okBin := filepath.Join(dir, "pinentry-ok")
	if err := os.WriteFile(okBin, []byte("#!/bin/sh\nprintf 'OK ready\\nD 654321\\nOK\\n'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	out, err := NewRealPinentryRunner(okBin).Run("GETPIN\n")
	assert.NoError(t, err)
	assert.Equal(t, "654321", out)

	failBin := filepath.Join(dir, "pinentry-fail")
	if err := os.WriteFile(failBin, []byte("#!/bin/sh\nprintf 'OK ready\\n'\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	_, err = NewRealPinentryRunner(failBin).Run("GETPIN\n")
	assert.Error(t, err)
}
