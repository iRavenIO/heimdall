package auth

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
)

// What an application that the owner marked as the installation's own may do beside any other application.

// ownApp says whether the caller is a user in such an application. credential has checked the token by then; the claim
// is read here because credential does not tell it. Any form of it but true is no mark.
func ownApp(r *http.Request) bool {
	c := credential.From(r.Context())
	if c.Kind != credential.User || !c.App || c.User == "" || c.Session == "" {
		return false
	}
	_, raw, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
		return false
	}
	_, first := claims["first_party"]
	return claims["own_app"] == true && !first
}

// withOwnApp registers a route for whoever the rule lets in and for an application of the installation's own. The
// router's rule cannot say the second, so it lets everybody through and the rule is decided here, before the handler.
func withOwnApp(rt *authz.Router, pattern string, f httpx.HandlerFunc, rule authz.Rule) {
	rt.Handle(pattern, func(w http.ResponseWriter, r *http.Request) error {
		if err := rule.Decide(credential.From(r.Context())); err != nil && !ownApp(r) {
			return err
		}
		return f(w, r)
	}, authz.Rule{AllowAnonymous: true, AllowUser: true})
}

// AppleAppsSetting lists the apps of Apple's systems that may use the passkeys of this address.
const AppleAppsSetting = "heimdall.apps.apple"

const (
	mostAppleApps = 10
	maxAppleApp   = 255
)

// An app is named by its team and its bundle id.
var appleApp = regexp.MustCompile(`^[A-Z0-9]{10}\.[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*$`)

// appleApps is GET /.well-known/apple-app-site-association. Apple's servers ask for it before an app may use a passkey
// of this address. Odin's config service does not know the form of a name, so a wrong one is left out here.
func (h *Handlers) appleApps(w http.ResponseWriter, _ *http.Request) error {
	var apps []string
	if h.AppleApps != nil {
		apps = slices.DeleteFunc(h.AppleApps(), func(a string) bool { return len(a) > maxAppleApp || !appleApp.MatchString(a) })
	}
	if len(apps) == 0 {
		return errs.New("not_found")
	}
	apps = apps[:min(len(apps), mostAppleApps)]
	b, err := json.Marshal(map[string]any{"webcredentials": map[string]any{"apps": apps}})
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, err = w.Write(b)
	return err
}
