package kms

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"
)

const secretTimeout = 60 * time.Second

// Secrets stores and reads key lines in the secret manager.
type Secrets interface {
	// Write stores line at name. The line holds key bytes.
	Write(ctx context.Context, name string, line []byte) error
	// Read returns the value at name, with the newline that the read command prints. The caller zeroes it.
	Read(ctx context.Context, name string) ([]byte, error)
}

// CmdSecrets runs the secret commands of .envrc.local as `bash -c "$cmd" _ "<name>"`. Key bytes move only on the standard input
// of the write command and the standard output of the read command. An error holds the exit status and never the output.
type CmdSecrets struct {
	ReadCmd, WriteCmd string
}

func (c CmdSecrets) command(ctx context.Context, script, name string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "bash", "-c", script, "_", name)
	cmd.Env = os.Environ()
	cmd.Stdout, cmd.Stderr = nil, nil
	return cmd
}

// Write implements Secrets. It sends line and one newline on a pipe that it opens itself.
func (c CmdSecrets) Write(ctx context.Context, name string, line []byte) error {
	if c.WriteCmd == "" {
		return errors.New("POC_SECRET_WRITE_CMD is not set in the environment of kmsd. Run: mise run kms:serve -- restart")
	}
	ctx, cancel := context.WithTimeout(ctx, secretTimeout)
	defer cancel()
	cmd := c.command(ctx, c.WriteCmd, name)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return errors.New("write command pipe failed")
	}
	if err := cmd.Start(); err != nil {
		return errors.New("write command did not start")
	}
	msg := append(bytes.Clone(line), '\n')
	_, werr := stdin.Write(msg)
	clear(msg)
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("write command for %s failed: %s", name, exitText(err))
	}
	if werr != nil {
		return fmt.Errorf("write command for %s failed: its input closed early", name)
	}
	return nil
}

// Read implements Secrets.
func (c CmdSecrets) Read(ctx context.Context, name string) ([]byte, error) {
	if c.ReadCmd == "" {
		return nil, errors.New("POC_SECRET_READ_CMD is not set in the environment of kmsd. Run: mise run kms:serve -- restart")
	}
	ctx, cancel := context.WithTimeout(ctx, secretTimeout)
	defer cancel()
	cmd := c.command(ctx, c.ReadCmd, name)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, errors.New("read command pipe failed")
	}
	if err := cmd.Start(); err != nil {
		return nil, errors.New("read command did not start")
	}
	buf, rerr := io.ReadAll(io.LimitReader(out, maxLine))
	if err := cmd.Wait(); err != nil {
		clear(buf)
		return nil, fmt.Errorf("read command for %s failed: %s", name, exitText(err))
	}
	if rerr != nil {
		clear(buf)
		return nil, fmt.Errorf("read command for %s failed: its output broke", name)
	}
	return buf, nil
}

func exitText(err error) string {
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
		return fmt.Errorf("the value read back at %s differs from the value written", name)
	}
	return nil
}
