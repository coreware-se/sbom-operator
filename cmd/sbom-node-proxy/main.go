package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ckotzbauer/sbom-operator/internal/nodeevidence"
)

func run() error {
	containerdSocket := flag.String("containerd-socket", "", "Absolute path to the host containerd Unix socket")
	evidenceSocket := flag.String("evidence-socket", "", "Absolute path to the pod-local evidence proxy socket")
	readinessCheck := flag.Bool("readiness-check", false, "Check the local containerd service and exit")
	flag.Parse()
	if *containerdSocket == "" || *evidenceSocket == "" {
		return fmt.Errorf("containerd and evidence proxy socket paths are required")
	}
	reader, err := nodeevidence.NewContainerdReader(*containerdSocket)
	if err != nil {
		return err
	}
	defer reader.Close()
	if *readinessCheck {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		proxy, err := nodeevidence.NewProxyReader(*evidenceSocket)
		if err != nil {
			return err
		}
		defer proxy.Close()
		if err := reader.Check(ctx); err != nil {
			return err
		}
		return proxy.Check(ctx)
	}
	server := nodeevidence.ProxyHTTPServer(reader, reader.Check)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	err = nodeevidence.ListenProxySocket(server, *evidenceSocket, 65532)
	if errors.Is(err, net.ErrClosed) || err == http.ErrServerClosed {
		return nil
	}
	return err
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
