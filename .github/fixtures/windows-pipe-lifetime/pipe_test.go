// Standalone operating-system test: only synthetic data and anonymous pipes.
// This does not contain application source, adapters, networking, or credentials.
package pipelifetime

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPipeFixtureChild(t *testing.T) {
	mode := os.Getenv("GENERIC_PIPE_FIXTURE_MODE")
	if mode == "" {
		return
	}
	fmt.Println("CHILD_ALIVE")
	switch mode {
	case "blocked":
		time.Sleep(30 * time.Second)
	case "silent":
		if _, e := io.CopyN(io.Discard, os.Stdin, 32); e != nil {
			os.Exit(10)
		}
		fmt.Println("READ_32")
		time.Sleep(30 * time.Second)
	case "eof":
		n, e := io.Copy(io.Discard, os.Stdin)
		if e != nil {
			os.Exit(11)
		}
		fmt.Printf("READ_EOF %d\n", n)
	case "reject":
		if _, e := io.CopyN(io.Discard, os.Stdin, 32); e != nil {
			os.Exit(12)
		}
		fmt.Println("REJECTED_AFTER_32")
		os.Exit(19)
	default:
		os.Exit(13)
	}
}

type pipeFixture struct {
	cmd    *exec.Cmd
	in     io.WriteCloser
	output chan string
	wait   chan error
	writer chan error
}

func newFixture(t *testing.T, mode string) *pipeFixture {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestPipeFixtureChild$")
	cmd.Env = append(os.Environ(), "GENERIC_PIPE_FIXTURE_MODE="+mode)
	in, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	out, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	f := &pipeFixture{cmd: cmd, in: in, output: make(chan string, 8), wait: make(chan error, 1), writer: make(chan error, 1)}
	go func() {
		s := bufio.NewScanner(out)
		for s.Scan() {
			f.output <- s.Text()
		}
		close(f.output)
		f.wait <- cmd.Wait()
	}()
	t.Cleanup(func() { _ = cmd.Process.Kill(); go in.Close() })
	if s := receive(t, f.output); s != "CHILD_ALIVE" {
		t.Fatal("wrong child status", s)
	}
	return f
}
func receive[T any](t *testing.T, c <-chan T) T {
	t.Helper()
	select {
	case v, ok := <-c:
		if !ok {
			t.Fatal("unexpected channel closure")
		}
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("bounded operation timed out")
		var z T
		return z
	}
}
func (f *pipeFixture) fill(n int) {
	go func() { _, e := io.Copy(f.in, bytes.NewReader(bytes.Repeat([]byte{0x5a}, n))); f.writer <- e }()
}

func TestAnonymousPipeLifetime(t *testing.T) {
	t.Log("OS=" + runtime.GOOS + " ARCH=" + runtime.GOARCH + " GO=" + runtime.Version())
	t.Run("blocked-writer-force", func(t *testing.T) {
		f := newFixture(t, "blocked")
		f.fill(4 << 20)
		select {
		case e := <-f.writer:
			t.Fatalf("expected pipe pressure, write returned %v", e)
		case <-time.After(150 * time.Millisecond):
		}
		// Closing a pipe with a pending write need not synchronously return. Keep
		// the supervisory action independent of that call and use actual process
		// wait and writer completion as separate postconditions.
		closeDone := make(chan error, 1)
		go func() { closeDone <- f.in.Close() }()
		start := time.Now()
		select {
		case e := <-f.wait:
			t.Fatalf("unexpected graceful exit %v", e)
		case <-time.After(100 * time.Millisecond):
		}
		if e := f.cmd.Process.Kill(); e != nil {
			t.Fatal(e)
		}
		if e := receive(t, f.wait); e == nil || f.cmd.ProcessState == nil || f.cmd.ProcessState.Success() {
			t.Fatal("force exit not independently observed", e)
		}
		if e := receive(t, f.writer); e == nil {
			t.Fatal("blocked write unexpectedly complete")
		}
		_ = receive(t, closeDone)
		fmt.Printf("PIPE_NATIVE_PASS blocked_writer=1 actual_exit=1 writer_joined=1 close_returned=1 elapsed_ms=%d\n", time.Since(start).Milliseconds())
	})
	t.Run("read-without-completion", func(t *testing.T) {
		f := newFixture(t, "silent")
		f.fill(32)
		if e := receive(t, f.writer); e != nil {
			t.Fatal(e)
		}
		if s := receive(t, f.output); s != "READ_32" {
			t.Fatal(s)
		}
		closeDone := make(chan error, 1)
		go func() { closeDone <- f.in.Close() }()
		select {
		case e := <-f.wait:
			t.Fatal("unexpected exit", e)
		case <-time.After(100 * time.Millisecond):
		}
		if e := f.cmd.Process.Kill(); e != nil {
			t.Fatal(e)
		}
		if e := receive(t, f.wait); e == nil || f.cmd.ProcessState == nil {
			t.Fatal("process exit not confirmed", e)
		}
		_ = receive(t, closeDone)
		fmt.Println("PIPE_NATIVE_PASS read_without_completion=1 actual_exit=1 close_returned=1")
	})
	t.Run("graceful-eof", func(t *testing.T) {
		f := newFixture(t, "eof")
		f.fill(262144)
		if e := receive(t, f.writer); e != nil {
			t.Fatal(e)
		}
		if e := f.in.Close(); e != nil {
			t.Fatal(e)
		}
		if s := receive(t, f.output); s != "READ_EOF 262144" {
			t.Fatal("incorrect byte count", s)
		}
		if e := receive(t, f.wait); e != nil || f.cmd.ProcessState == nil || !f.cmd.ProcessState.Success() {
			t.Fatal("graceful exit missing", e)
		}
		fmt.Println("PIPE_NATIVE_PASS graceful_eof=1 actual_exit=1 exact_bytes=262144")
	})
	t.Run("early-rejection", func(t *testing.T) {
		f := newFixture(t, "reject")
		f.fill(4 << 20)
		if s := receive(t, f.output); !strings.HasPrefix(s, "REJECTED_AFTER_32") {
			t.Fatal(s)
		}
		if e := receive(t, f.writer); e == nil {
			t.Fatal("rejected child consumed whole writer")
		}
		if e := receive(t, f.wait); e == nil || f.cmd.ProcessState == nil || f.cmd.ProcessState.ExitCode() != 19 {
			t.Fatal("wrong rejection exit", e)
		}
		fmt.Println("PIPE_NATIVE_PASS early_rejection=1 actual_exit=1 writer_joined=1 exit_code=19")
	})
}
