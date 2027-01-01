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
	if len(os.Args) == 2 || len(os.Args) == 3 && (os.Args[1] == "password-link" || os.Args[1] == "totp-off") {
		command = os.Args[1]
	}
	run := func(ctx context.Context) error { return app.Run(ctx, command) }
	switch command {
	case "version":
		fmt.Println(version.Release)
		return
	case "auth", "members", "keys", "migrate":
	case "password-link":
		if len(os.Args) == 2 {
			usage()
		}
		run = func(ctx context.Context) error { return app.PasswordLink(ctx, os.Args[2], os.Stdout) }
	case "totp-off":
		if len(os.Args) == 2 {
			usage()
		}
		run = func(ctx context.Context) error { return app.TOTPOff(ctx, os.Args[2], os.Stdout) }
	default:
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	err := run(ctx)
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

func usage() {
	fmt.Fprintln(os.Stderr, "usage: heimdall auth|members|keys|migrate|version\n       heimdall password-link <address>\n       heimdall totp-off <address>")
	os.Exit(2)
}
