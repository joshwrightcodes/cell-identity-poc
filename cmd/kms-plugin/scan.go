package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	kmsapi "k8s.io/kms/apis/v2"

	"github.com/joshwrightcodes/cell-identity-poc/internal/kms"
)

const kmsPrefix = "k8s:enc:kms:v2:poc-kms:"

// scanResult holds counts only: the values under each key_id of the KMS provider, and the plain values. Other counts values that
// carry another encryption prefix.
type scanResult struct {
	ByKeyID map[string]int `json:"by_key_id"`
	Plain   int            `json:"plain"`
	Other   int            `json:"other"`
}

var errScanInput = errors.New("the input is not an etcdctl JSON object")

// scan reads `etcdctl get <prefix> -w json` and counts the values. It decodes one value at a time, prints no value and no key,
// and clears each value after the count.
func scan(r io.Reader) (scanResult, error) {
	res := scanResult{ByKeyID: map[string]int{}}
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return res, errScanInput
	}
	for dec.More() {
		tok, err := dec.Token()
		name, _ := tok.(string)
		if err != nil {
			return res, errScanInput
		}
		if name != "kvs" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return res, errScanInput
			}
			continue
		}
		if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
			return res, errors.New("the kvs field is not a list")
		}
		for dec.More() {
			var kv struct {
				Value []byte `json:"value"`
			}
			if err := dec.Decode(&kv); err != nil {
				return res, errors.New("a key-value pair does not decode")
			}
			count(&res, kv.Value)
			clear(kv.Value)
		}
		if _, err := dec.Token(); err != nil {
			return res, errors.New("the kvs list does not end")
		}
	}
	return res, nil
}

func count(res *scanResult, v []byte) {
	switch {
	case bytes.HasPrefix(v, []byte(kmsPrefix)):
		id, ok := keyIDOf(v[len(kmsPrefix):])
		if !ok || !kms.ValidKeyID(id) {
			id = "unknown"
		}
		res.ByKeyID[id]++
	case bytes.HasPrefix(v, []byte("k8s:enc:")):
		res.Other++
	default:
		res.Plain++
	}
}

// keyIDOf reads field 2 (keyID, a string) of the protobuf message EncryptedObject, the value after the provider prefix.
func keyIDOf(b []byte) (string, bool) {
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			return "", false
		}
		b = b[n:]
		field, wire := tag>>3, tag&7
		switch wire {
		case 0:
			_, n := binary.Uvarint(b)
			if n <= 0 {
				return "", false
			}
			b = b[n:]
		case 1:
			if len(b) < 8 {
				return "", false
			}
			b = b[8:]
		case 5:
			if len(b) < 4 {
				return "", false
			}
			b = b[4:]
		case 2:
			l, n := binary.Uvarint(b)
			if n <= 0 || uint64(len(b)-n) < l {
				return "", false
			}
			body := b[n : n+int(l)]
			b = b[n+int(l):]
			if field == 2 {
				return string(body), true
			}
		default:
			return "", false
		}
	}
	return "", false
}

// probe asks the service on the socket for its Status and returns the key_id. It proves that the plugin answers.
func probe(ctx context.Context, socket string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := grpc.NewClient("passthrough:///"+socket,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		}))
	if err != nil {
		return "", errors.New("open the socket failed")
	}
	defer conn.Close()
	resp, err := kmsapi.NewKeyManagementServiceClient(conn).Status(ctx, &kmsapi.StatusRequest{})
	if err != nil {
		return "", errors.New("the plugin does not answer Status")
	}
	if resp.Healthz != "ok" || resp.KeyId == "" {
		return "", errors.New("the plugin reports a failing health")
	}
	return resp.KeyId, nil
}
