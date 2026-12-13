package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/joshwrightcodes/cell-identity-poc/internal/cli"
)

const (
	stageMode = "stage"
	stageName = "cluster-jwt-stage"

	stagedKey    = "intermediate.key"
	stagedCert   = "intermediate.crt"
	stagedRoot   = "root.crt"
	stagedPgpass = "pgpass"
)

type stageConfig struct {
	pod, podPrefix, upstream, datastore, to string
	dbHost, dbName, dbUser                  string
	dbPort                                  int
}

func parseStage(args []string) (stageConfig, error) {
	fs := flag.NewFlagSet(stageMode, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var c stageConfig
	fs.StringVar(&c.pod, "pod", "", "pod name, which ends in the ordinal of the server")
	fs.StringVar(&c.podPrefix, "pod-prefix", "spire-server", "name of the StatefulSet that owns the pod")
	fs.StringVar(&c.upstream, "upstream", "", "directory of the upstream secret")
	fs.StringVar(&c.datastore, "datastore", "", "directory of the datastore secret; empty writes no pgpass")
	fs.StringVar(&c.to, "to", "", "directory that receives the staged files")
	fs.StringVar(&c.dbHost, "db-host", "spire-datastore.spire-system.svc.cluster.local", "datastore host")
	fs.IntVar(&c.dbPort, "db-port", 5432, "datastore port")
	fs.StringVar(&c.dbName, "db-name", "spire", "datastore database")
	fs.StringVar(&c.dbUser, "db-user", "spire", "datastore role")
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	switch {
	case fs.NArg() != 0:
		return c, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	case c.pod == "" || c.upstream == "" || c.to == "":
		return c, errors.New("--pod, --upstream and --to are required")
	case c.dbPort < 1 || c.dbPort > 65535:
		return c, errors.New("--db-port is out of range")
	}
	return c, nil
}

// podOrdinal returns the ordinal of a pod named prefix-<n>, where n is a canonical decimal.
func podOrdinal(pod, prefix string) (int, error) {
	s, ok := strings.CutPrefix(pod, prefix+"-")
	if ok {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 && strconv.Itoa(n) == s {
			return n, nil
		}
	}
	return 0, fmt.Errorf("pod name %q is not %s-<ordinal>", pod, prefix)
}

// pgpassField escapes ":" and "\" as the PostgreSQL password file format defines.
func pgpassField(s string) string {
	return strings.NewReplacer(`\`, `\\`, `:`, `\:`).Replace(s)
}

// writeAtomic writes data to dir/name through a temporary file in dir, so that a partial file never
// exists under the final name. Errors name the final file only.
func writeAtomic(dir, name string, data []byte, mode os.FileMode) error {
	final := filepath.Join(dir, name)
	tmp, err := os.CreateTemp(dir, "."+name+".tmp-*")
	if err != nil {
		return fmt.Errorf("create a temporary file for %s", final)
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp.Name())
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set the mode of %s", final)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s", final)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s", final)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write %s", final)
	}
	if err := os.Rename(tmp.Name(), final); err != nil {
		return fmt.Errorf("rename to %s", final)
	}
	ok = true
	return nil
}

func readStageFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s", path)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("%s is empty", path)
	}
	return b, nil
}

// stage copies the intermediate pair of the pod and the root certificate from the upstream directory
// to the target directory, and with a datastore directory writes a pgpass file there.
func stage(args []string, stdout io.Writer) int {
	c, err := parseStage(args)
	if err != nil {
		cli.Fail(stdout, stageName, err)
		return exitConfig
	}
	n, err := podOrdinal(c.pod, c.podPrefix)
	if err != nil {
		cli.Fail(stdout, stageName, err)
		return exitConfig
	}
	if err := runStage(c, n); err != nil {
		cli.Fail(stdout, stageName, err)
		return 1
	}
	return 0
}

func runStage(c stageConfig, n int) error {
	key, err := readStageFile(filepath.Join(c.upstream, "intermediate-key-"+strconv.Itoa(n)))
	if err != nil {
		return err
	}
	crt, err := readStageFile(filepath.Join(c.upstream, "intermediate-cert-"+strconv.Itoa(n)))
	if err != nil {
		return err
	}
	root, err := readStageFile(filepath.Join(c.upstream, "root-cert"))
	if err != nil {
		return err
	}
	var pgpass []byte
	if c.datastore != "" {
		pwPath := filepath.Join(c.datastore, "password")
		pw, err := readStageFile(pwPath)
		if err != nil {
			return err
		}
		p := strings.TrimSuffix(string(pw), "\n")
		if p == "" || strings.ContainsAny(p, "\r\n") {
			return fmt.Errorf("%s is not a one-line password", pwPath)
		}
		pgpass = []byte(strings.Join([]string{pgpassField(c.dbHost), strconv.Itoa(c.dbPort),
			pgpassField(c.dbName), pgpassField(c.dbUser), pgpassField(p)}, ":") + "\n")
	}
	if err := os.MkdirAll(c.to, 0o755); err != nil {
		return fmt.Errorf("create %s", c.to)
	}
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{stagedKey, key, 0o400},
		{stagedCert, crt, 0o444},
		{stagedRoot, root, 0o444},
	} {
		if err := writeAtomic(c.to, f.name, f.data, f.mode); err != nil {
			return err
		}
	}
	if pgpass == nil {
		if err := os.Remove(filepath.Join(c.to, stagedPgpass)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s", filepath.Join(c.to, stagedPgpass))
		}
		return nil
	}
	return writeAtomic(c.to, stagedPgpass, pgpass, 0o600)
}
