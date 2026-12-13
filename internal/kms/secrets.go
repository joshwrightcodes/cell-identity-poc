package kms

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"
)

const (
	secretTimeout = 30 * time.Second
	// secretWaitDelay bounds the wait for the pipes after the process group is killed.
	secretWaitDelay = 2 * time.Second
)

// Secrets stores and reads key lines in the secret manager.
type Secrets interface {
	// Write stores line at name. The line holds key bytes.
	Write(ctx context.Context, name string, line []byte) error
	// Read returns the value at name, with the newline that the read command prints. The caller zeroes it.
	Read(ctx context.Context, name string) ([]byte, error)
}

// CmdSecrets runs the secret commands of .envrc.local as `bash -c "$cmd" _ "<name>"`. Key bytes move only on the standard input
// of the write command and the standard output of the read command. An error holds the exit status and never the output.
// Each command runs in its own process group, and the group dies at the timeout, so a child that holds a pipe cannot hold the call.
type CmdSecrets struct {
	ReadCmd, WriteCmd string
	// Timeout overrides the timeout of one command. Tests use it.
	Timeout time.Duration
}

func (c CmdSecrets) command(ctx context.Context, script, name string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "bash", "-c", script, "_", name)
	cmd.Env = os.Environ()
	cmd.Stdout, cmd.Stderr = nil, nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = secretWaitDelay
	return cmd
}

func (c CmdSecrets) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return secretTimeout
}

// Write implements Secrets. It sends line and one newline on a pipe that it opens itself.
func (c CmdSecrets) Write(ctx context.Context, name string, line []byte) error {
	if c.WriteCmd == "" {
		return errors.New("POC_SECRET_WRITE_CMD is not set in the environment of kmsd. Run: mise run kms:serve -- restart")
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	cmd := c.command(ctx, c.WriteCmd, name)
	msg := append(bytes.Clone(line), '\n')
	defer clear(msg)
	cmd.Stdin = bytes.NewReader(msg)
	if err := runGroup(cmd); err != nil {
		return fmt.Errorf("the secret write command failed: %s", exitText(ctx, err))
	}
	return nil
}

// runGroup runs cmd and then kills its process group, so a background child of the command ends with it.
func runGroup(cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	err := cmd.Wait()
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	return err
}

// capBuffer keeps at most maxLine bytes and fails the write beyond that. The caller zeroes the bytes.
type capBuffer struct{ b []byte }

func (c *capBuffer) Write(p []byte) (int, error) {
	if len(c.b)+len(p) > maxLine {
		return 0, errors.New("output too long")
	}
	c.b = append(c.b, p...)
	return len(p), nil
}

// Read implements Secrets.
func (c CmdSecrets) Read(ctx context.Context, name string) ([]byte, error) {
	if c.ReadCmd == "" {
		return nil, errors.New("POC_SECRET_READ_CMD is not set in the environment of kmsd. Run: mise run kms:serve -- restart")
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	cmd := c.command(ctx, c.ReadCmd, name)
	out := &capBuffer{b: make([]byte, 0, maxLine)}
	cmd.Stdout = out
	if err := runGroup(cmd); err != nil {
		clear(out.b)
		return nil, fmt.Errorf("the secret read command failed: %s", exitText(ctx, err))
	}
	return out.b, nil
}

func exitText(ctx context.Context, err error) string {
	if ctx.Err() != nil {
		return "timed out"
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return fmt.Sprintf("exit status %d", ee.ExitCode())
	}
	return "did not run"
}

// storeAndCheck writes line at name, reads it back, and compares the two in constant time.
func storeAndCheck(ctx context.Context, s Secrets, name string, line []byte) error {
	if err := s.Write(ctx, name, line); err != nil {
		return err
	}
	got, err := s.Read(ctx, name)
	if err != nil {
		return err
	}
	defer clear(got)
	got = bytes.TrimSuffix(got, []byte("\n"))
	if subtle.ConstantTimeCompare(got, line) != 1 {
		return errors.New("the value read back from the secret store differs from the value written")
	}
	return nil
}
