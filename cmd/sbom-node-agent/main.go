package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/ckotzbauer/sbom-operator/internal/nodeevidence"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func checkReadiness(ctx context.Context, socket, address, certFile, keyFile, caFile, clientURI string) error {
	reader, err := nodeevidence.NewProxyReader(socket)
	if err != nil {
		return err
	}
	defer reader.Close()
	if err := reader.Check(ctx); err != nil {
		return err
	}
	if _, err := nodeevidence.AgentTLSConfigFromFiles(certFile, keyFile, caFile, clientURI); err != nil {
		return fmt.Errorf("agent TLS credentials unavailable: %w", err)
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return fmt.Errorf("agent listener unavailable: %w", err)
	}
	return conn.Close()
}

func run() error {
	socket := flag.String("evidence-socket", "", "Absolute path to the pod-local evidence proxy Unix socket")
	address := flag.String("listen", ":9443", "Agent HTTPS listen address")
	readinessCheck := flag.Bool("readiness-check", false, "Check local socket and listener, then exit")
	readinessAddress := flag.String("readiness-address", "127.0.0.1:9443", "Local agent address for the readiness check")
	certFile := flag.String("tls-cert", "", "Server certificate file")
	keyFile := flag.String("tls-key", "", "Server private key file")
	clientCAFile := flag.String("client-ca", "", "CA file used to verify operator client certificates")
	clientURI := flag.String("client-uri", "", "Required URI SAN on the operator client certificate")
	identityNamespace := flag.String("identity-namespace", "", "Namespace for the pod-bound identity token")
	identityServiceAccount := flag.String("identity-service-account", "", "Service account for the pod-bound identity token")
	identityPod := flag.String("identity-pod", "", "Agent pod name for the pod-bound identity token")
	identityPodUID := flag.String("identity-pod-uid", "", "Agent pod UID for the pod-bound identity token")
	flag.Parse()
	if *readinessCheck {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return checkReadiness(ctx, *socket, *readinessAddress, *certFile, *keyFile, *clientCAFile, *clientURI)
	}
	if *socket == "" || *certFile == "" || *keyFile == "" || *clientCAFile == "" || *clientURI == "" {
		return fmt.Errorf("evidence proxy socket, server certificate and key, client CA and client URI are required")
	}
	config, err := nodeevidence.AgentTLSConfigFromFiles(*certFile, *keyFile, *clientCAFile, *clientURI)
	if err != nil {
		return err
	}
	reader, err := nodeevidence.NewProxyReader(*socket)
	if err != nil {
		return err
	}
	defer reader.Close()
	handler := nodeevidence.AgentHandler(reader)
	if *identityNamespace != "" || *identityServiceAccount != "" || *identityPod != "" || *identityPodUID != "" {
		if *identityNamespace == "" || *identityServiceAccount == "" || *identityPod == "" || *identityPodUID == "" {
			return fmt.Errorf("pod identity requires namespace, service account, pod name and pod UID")
		}
		kubeConfig, err := rest.InClusterConfig()
		if err != nil {
			return fmt.Errorf("agent Kubernetes configuration unavailable")
		}
		kubeClient, err := kubernetes.NewForConfig(kubeConfig)
		if err != nil {
			return fmt.Errorf("agent Kubernetes client unavailable")
		}
		tokenSource, err := nodeevidence.AgentTokenSource(kubeClient.CoreV1().ServiceAccounts(*identityNamespace), *identityServiceAccount,
			*identityPod, types.UID(*identityPodUID), *certFile)
		if err != nil {
			return err
		}
		handler = nodeevidence.AgentHandlerWithIdentity(reader, tokenSource)
	}
	server := nodeevidence.AgentHTTPServer(*address, handler, config)
	return server.ListenAndServeTLS("", "")
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
