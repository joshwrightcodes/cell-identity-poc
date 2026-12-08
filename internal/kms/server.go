package kms

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"time"
)

const (
	// Wire paths. A client sends a JSON body to POST /v1/wrap and POST /v1/unwrap, and sends POST /v1/status with no body.
	// The server derives the cluster from the client certificate and reads no cluster from the request.
	PathWrap   = "/v1/wrap"
	PathUnwrap = "/v1/unwrap"
	PathStatus = "/v1/status"

	maxBody = 64 << 10
)

// WrapRequest is the body of a wrap call: the data key in standard base64.
type WrapRequest struct {
	Plaintext []byte `json:"plaintext"`
}

// WrapResponse is the answer to a wrap call.
type WrapResponse struct {
	KeyID      string `json:"key_id"`
	Ciphertext []byte `json:"ciphertext"`
}

// UnwrapRequest is the body of an unwrap call.
type UnwrapRequest struct {
	KeyID      string `json:"key_id"`
	Ciphertext []byte `json:"ciphertext"`
}

// UnwrapResponse is the answer to an unwrap call.
type UnwrapResponse struct {
	Plaintext []byte `json:"plaintext"`
}

// StatusResponse is the answer to a status call: the active key_id of the cluster of the client.
type StatusResponse struct {
	KeyID   string `json:"key_id"`
	Healthy bool   `json:"healthy"`
}

type errorResponse struct {
	Error string `json:"error"`
}

// Server answers wrap, unwrap and status over mTLS for the bound cluster of the client certificate.
type Server struct {
	Ring     KeyRing
	Bindings *Bindings
	Metrics  *Metrics
	Log      *slog.Logger
	Now      func() time.Time
	// ServerCert returns the certificate that the listener presents.
	ServerCert func() (*tls.Certificate, error)
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.New(slog.DiscardHandler)
}

// TLSConfig returns the configuration of the listener: TLS 1.3 only, and a request for a client certificate that the handler
// checks against the binding of the cluster.
func (s *Server) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		ClientAuth: tls.RequestClientCert,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.ServerCert()
		},
	}
}

// clusterOf returns the cluster of the client, from its certificate alone.
func (s *Server) clusterOf(r *http.Request) (string, error) {
	if r.TLS == nil {
		return "", ErrDenied
	}
	return s.Bindings.Authenticate(r.TLS.PeerCertificates, s.now())
}

// Handler returns the HTTP handler of the three calls.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+PathWrap, func(w http.ResponseWriter, r *http.Request) { s.serve(w, r, "wrap", s.wrap) })
	mux.HandleFunc("POST "+PathUnwrap, func(w http.ResponseWriter, r *http.Request) { s.serve(w, r, "unwrap", s.unwrap) })
	mux.HandleFunc("POST "+PathStatus, func(w http.ResponseWriter, r *http.Request) { s.serve(w, r, "status", s.status) })
	return mux
}

// Serve is an http.Server with the limits of kmsd.
func (s *Server) Serve() *http.Server {
	return &http.Server{
		Handler:           s.Handler(),
		TLSConfig:         s.TLSConfig(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
}

type handler func(cluster string, body []byte) (resp any, outcome string, status int)

func (s *Server) serve(w http.ResponseWriter, r *http.Request, op string, h handler) {
	cluster, err := s.clusterOf(r)
	if err != nil {
		s.Metrics.Request(r.Context(), "unknown", op, OutcomeDenied)
		s.log().Warn("kmsd request denied", "op", op)
		reply(w, http.StatusUnauthorized, errorResponse{"denied"})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		s.Metrics.Request(r.Context(), cluster, op, OutcomeBadRequest)
		reply(w, http.StatusBadRequest, errorResponse{"bad_request"})
		return
	}
	defer clear(body)
	resp, outcome, status := h(cluster, body)
	s.Metrics.Request(r.Context(), cluster, op, outcome)
	s.log().Info("kmsd request", "cluster", cluster, "op", op, "outcome", outcome)
	reply(w, status, resp)
	if u, ok := resp.(UnwrapResponse); ok {
		clear(u.Plaintext)
	}
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeStrict(body []byte, v any) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil && !dec.More()
}

func bad() (any, string, int) {
	return errorResponse{"bad_request"}, OutcomeBadRequest, http.StatusBadRequest
}

func (s *Server) wrap(cluster string, body []byte) (any, string, int) {
	var req WrapRequest
	if !decodeStrict(body, &req) || len(req.Plaintext) == 0 {
		return bad()
	}
	defer clear(req.Plaintext)
	id, wrapped, err := s.Ring.Wrap(cluster, req.Plaintext)
	switch {
	case errors.Is(err, ErrNoKEK):
		return errorResponse{"no_kek"}, OutcomeNoKEK, http.StatusServiceUnavailable
	case err != nil:
		return errorResponse{"error"}, OutcomeError, http.StatusInternalServerError
	}
	return WrapResponse{KeyID: id, Ciphertext: wrapped}, OutcomeOK, http.StatusOK
}

func (s *Server) unwrap(cluster string, body []byte) (any, string, int) {
	var req UnwrapRequest
	if !decodeStrict(body, &req) || req.KeyID == "" || len(req.Ciphertext) == 0 {
		return bad()
	}
	plain, err := s.Ring.Unwrap(cluster, req.KeyID, req.Ciphertext)
	switch {
	case errors.Is(err, ErrNoKEK):
		return errorResponse{"no_kek"}, OutcomeNoKEK, http.StatusServiceUnavailable
	case errors.Is(err, ErrRetired):
		return errorResponse{"key_retired"}, OutcomeRetired, http.StatusGone
	case err != nil:
		return errorResponse{"unwrap_failed"}, OutcomeError, http.StatusBadRequest
	}
	return UnwrapResponse{Plaintext: plain}, OutcomeOK, http.StatusOK
}

func (s *Server) status(cluster string, _ []byte) (any, string, int) {
	id := s.Ring.Active(cluster)
	if id == "" {
		return errorResponse{"no_kek"}, OutcomeNoKEK, http.StatusServiceUnavailable
	}
	return StatusResponse{KeyID: id, Healthy: true}, OutcomeOK, http.StatusOK
}
