package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/joshwrightcodes/cell-identity-poc/internal/hostsvc"
)

const encryptionUsage = "usage: hostsvc encryption init|status --cluster <name> | rewrite --cluster <name> | canary --cluster <name> --key-id <id> | count --cluster <name> --key-id <id> | pins <pin>... [--kms-socket <path>] [--repo-root <dir>]"

var portRE = regexp.MustCompile(`^[0-9]{1,5}$`)

// configureEncryption connects the service to kmsd and to the plugin image, so that a create of a cluster with the component
// admission turns on encryption at rest, and the encryption command works.
func configureEncryption(svc *hostsvc.Service, socket, repoRoot string) {
	if svc.KMS != nil {
		return
	}
	if socket == "" {
		if socket = os.Getenv("POC_KMS_SOCKET"); socket == "" {
			socket = "build/kms/ctl.sock"
		}
	}
	svc.KMS = hostsvc.SocketKMS{Socket: socket}
	svc.PluginImage = func() (string, error) {
		return hostsvc.ImageFromEnvFile(filepath.Join(repoRoot, "build", "images.env"), hostsvc.PluginImageVar)
	}
	if p := os.Getenv("KMSD_PORT"); portRE.MatchString(p) {
		svc.KmsdAddr = "host.docker.internal:" + p
	}
}

type encryptionOut struct {
	KeyID   string         `json:"key_id"`
	Plain   int            `json:"plain"`
	ByKeyID map[string]int `json:"by_key_id"`
	Plugin  bool           `json:"plugin"`
}

func encryption(ctx context.Context, svc *hostsvc.Service, sub, cluster, keyID string, pins []string, out io.Writer) error {
	if sub == "pins" {
		return svc.WritePins(ctx, pins)
	}
	if cluster == "" {
		return errors.New("encryption " + sub + " needs --cluster")
	}
	switch sub {
	case "init", "status":
		st, err := svc.Encryption(ctx, cluster, sub)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(encryptionOut{KeyID: st.KeyID, Plain: st.Plain, ByKeyID: st.ByKeyID, Plugin: st.Plugin})
	case "rewrite":
		return svc.Rewrite(ctx, cluster)
	case "canary":
		if keyID == "" {
			return errors.New("encryption canary needs --key-id")
		}
		return svc.Canary(ctx, cluster, keyID)
	case "count":
		if keyID == "" {
			return errors.New("encryption count needs --key-id")
		}
		n, err := svc.CountKeyID(ctx, cluster, keyID)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, strconv.Itoa(n))
		return err
	}
	return errors.New(encryptionUsage)
}
