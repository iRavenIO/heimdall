package app

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/version"
)

// ErrNoTerminalForTOTP is what TOTPOff answers when it is not run by a person at a terminal.
var ErrNoTerminalForTOTP = errors.New("totp-off is for a person at a terminal: run it with one, for example with kubectl exec -it")

// TOTPOff takes the time-based code off the account with this address at once. Whoever runs the installation does it,
// where nobody else can ask for it: the owner's own account. It needs a terminal, so that no job does it unseen.
func TOTPOff(ctx context.Context, address string, terminal *os.File) error {
	info, err := terminal.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return ErrNoTerminalForTOTP
	}
	b, err := readBoot()
	if err != nil {
		return err
	}
	logx.Setup(os.Stderr, "totp-off", false)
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
	err = p.members().TakeTOTPOffNow(ctx, address)
	switch {
	case errs.Is(err, "not_found"):
		return errors.New("no account has this address")
	case errs.Is(err, "invalid_request"):
		return errors.New("this is no address")
	case errs.Is(err, "version_conflict"):
		return errors.New("this account has no time-based code")
	case err != nil:
		return err
	}
	_, err = fmt.Fprintln(terminal, "The time-based code is off the account, and its sessions are ended. The password and the other ways to sign in are as they were.")
	return err
}
