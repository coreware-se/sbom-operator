package nodeevidence

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type localReader interface {
	Resolve(context.Context, string) (string, error)
}

type evidenceRequest struct {
	ContainerID string `json:"containerID"`
}

type evidenceResponse struct {
	ConfigDigest  string `json:"configDigest"`
	IdentityToken string `json:"identityToken,omitempty"`
}

// AgentHandler returns only a config digest, never the container metadata.
func AgentHandler(reader localReader) http.Handler {
	return agentHandler(reader, nil)
}

// AgentHandlerWithIdentity includes a short-lived identity token in the response.
func AgentHandlerWithIdentity(reader localReader, token func(context.Context) (string, error)) http.Handler {
	if token == nil {
		token = func(context.Context) (string, error) { return "", fmt.Errorf("identity source unavailable") }
	}
	return agentHandler(reader, token)
}

func agentHandler(reader localReader, token func(context.Context) (string, error)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/evidence", func(w http.ResponseWriter, r *http.Request) {
		var request evidenceRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil || !ValidContainerID(request.ContainerID) {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		var extra any
		if err := decoder.Decode(&extra); err != io.EOF {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		digest, err := reader.Resolve(r.Context(), request.ContainerID)
		if err != nil || !ValidConfigDigest(digest) {
			http.Error(w, "evidence unavailable", http.StatusServiceUnavailable)
			return
		}
		result := evidenceResponse{ConfigDigest: digest}
		if token != nil {
			identityToken, err := token(r.Context())
			if err != nil || identityToken == "" || len(identityToken) > 16384 {
				http.Error(w, "identity unavailable", http.StatusServiceUnavailable)
				return
			}
			result.IdentityToken = identityToken
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(result)
	})
	return mux
}

// AgentTLSConfig requires a CA-verified client certificate with the configured URI identity.
func AgentTLSConfig(cert tls.Certificate, clientCAs *x509.CertPool, clientURI string) (*tls.Config, error) {
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil || clientCAs == nil || clientURI == "" {
		return nil, fmt.Errorf("agent requires server certificate, client CA and client URI identity")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
				return fmt.Errorf("unverified client certificate")
			}
			for _, uri := range state.PeerCertificates[0].URIs {
				if uri.String() == clientURI {
					return nil
				}
			}
			return fmt.Errorf("client certificate identity rejected")
		},
	}, nil
}

func AgentHTTPServer(address string, handler http.Handler, config *tls.Config) *http.Server {
	return &http.Server{
		Addr:              address,
		Handler:           handler,
		TLSConfig:         config,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    4096,
	}
}

func validNodeName(name string) bool {
	return name != "" && len(name) <= 253 && !strings.ContainsAny(name, "/:@ \t\r\n")
}
