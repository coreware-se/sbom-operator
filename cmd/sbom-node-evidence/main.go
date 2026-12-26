package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ckotzbauer/sbom-operator/internal/nodeevidence"
)

func main() {
	timer := time.AfterFunc(10*time.Second, func() { _ = os.Stdin.Close() })
	input, err := io.ReadAll(io.LimitReader(os.Stdin, 66))
	timer.Stop()
	var id string
	if err == nil {
		id, err = nodeevidence.ParseRequest(string(input))
	}
	if err == nil {
		var digest string
		digest, err = nodeevidence.InspectLocal(context.Background(), id)
		if err == nil {
			fmt.Fprintln(os.Stdout, digest)
			return
		}
	}
	fmt.Fprintln(os.Stderr, "unable to provide node evidence")
	os.Exit(1)
}
