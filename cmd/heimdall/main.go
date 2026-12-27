// Command heimdall is the one program of Heimdall. The first argument chooses what it does.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/iRavenIO/heimdall/internal/app"
	"github.com/iRavenIO/odin/pkg/version"
)

func main() {
	var command string
	if len(os.Args) == 2 {
		command = os.Args[1]
	}
	switch command {
	case "version":
		fmt.Println(version.Release)
		return
	case "auth", "members", "keys", "migrate":
	default:
		fmt.Fprintln(os.Stderr, "usage: heimdall auth|members|keys|migrate|version")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	err := app.Run(ctx, command)
	stop()
	if err == nil {
		return
	}
	fmt.Fprintln(os.Stderr, "heimdall:", err)
	if errors.Is(err, app.ErrRefused) {
		os.Exit(version.ExitRefused)
	}
	os.Exit(1)
}
