package app

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/version"
)

// ErrNoTerminal is what PasswordLink answers when its output is no terminal.
var ErrNoTerminal = errors.New("password-link shows its link in a terminal and nowhere else: run it with one, for example with kubectl exec -it")

// PasswordLink shows a link that sets the password of an account, in the terminal and in no log.
func PasswordLink(ctx context.Context, address string, terminal *os.File) error {
	info, err := terminal.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return ErrNoTerminal
	}
	b, err := readBoot()
	if err != nil {
		return err
	}
	logx.Setup(os.Stderr, "password-link", false)
	p, err := open(b, "auth")
	if err != nil {
		return err
	}
	defer p.close()
	state, err := p.install.State(ctx)
	if err != nil {
		return err
	}
	if err := version.CheckStart(state.Version, state.UpgradingTo); err != nil {
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	link, err := p.auth().PasswordLink(ctx, address)
	switch {
	case errs.Is(err, "not_found"):
		return errors.New("no active account has this address")
	case errs.Is(err, "invalid_request"):
		return errors.New("this is no address")
	case err != nil:
		return err
	}
	_, err = fmt.Fprintf(terminal, "This link sets the password of the account, once, within %d minutes. Give it to nobody but its person.\n\n%s\n",
		int(txn.HandedLife.Minutes()), link)
	return err
}
