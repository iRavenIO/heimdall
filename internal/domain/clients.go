package domain

import (
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The ids of the first-party clients.
const (
	ClientConsole = "cli_yggdrasil"
	ClientPortal  = "cli_draupnir"
)

// audiences are the products for which alone a token can be made. Such a token is taken by that product and by no
// other, and lives for AudienceLife.
var audiences = []string{"bifrost"}

// AudienceOf reads the resource that a client names at the token route (RFC 8707): the base address and the name of
// the product, "https://odin.example/bifrost". It reports false for every other word.
func AudienceOf(resource, base string) (string, bool) {
	for _, name := range audiences {
		if resource == strings.TrimRight(base, "/")+"/"+name {
			return name, true
		}
	}
	return "", false
}

// ClientAudiences are the audiences that a client may ask a token for. Only the two first-party pages have any: a
// product takes such a token only from a person in one of them.
func ClientAudiences(client string) []string {
	if client == ClientConsole || client == ClientPortal {
		return slices.Clone(audiences)
	}
	return nil
}

// FirstPartyAddresses are the addresses of the first-party pages. They come from the base address and are not
// kept in the rows.
func FirstPartyAddresses(client, base string) (redirects, logouts []string) {
	base = strings.TrimRight(base, "/")
	switch client {
	case ClientConsole:
		return []string{base + "/console/callback"}, []string{base + "/console/"}
	case ClientPortal:
		return []string{base + "/callback"}, []string{}
	}
	return []string{}, []string{}
}

const (
	maxRedirect = 2000
	maxOrigin   = 259 // https:// + 253 characters, and a port
)

// A private-use scheme is a domain name turned round (RFC 8252 section 7.1), so it has a dot; no scheme that a
// browser gives a meaning of its own has one.
var privateScheme = regexp.MustCompile(`^[a-z][a-z0-9-]*(\.[a-z0-9-]+)+$`)

// loopback reads an address of the machine the app runs on: http, localhost or 127.0.0.1.
func loopback(address string) (*url.URL, bool) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "http" || u.Opaque != "" || u.User != nil {
		return nil, false
	}
	return u, u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"
}

// ValidRedirect says whether a client may register an address to send a browser back to: https; http only on
// the machine itself; or the private-use scheme of a native app. No wildcard, fragment or user.
func ValidRedirect(address string) bool {
	if address == "" || len(address) > maxRedirect || strings.ContainsAny(address, "#*\\") ||
		strings.ContainsFunc(address, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return false
	}
	u, err := url.Parse(address)
	if err != nil || u.User != nil {
		return false
	}
	switch {
	case strings.HasPrefix(address, "https://"):
		return u.Hostname() != "" && validPort(u)
	case strings.HasPrefix(address, "http://"):
		_, ok := loopback(address)
		return ok && validPort(u)
	default:
		scheme, rest, ok := strings.Cut(address, ":")
		return ok && privateScheme.MatchString(scheme) && strings.HasPrefix(rest, "/") && !strings.HasPrefix(rest, "//")
	}
}

func validPort(u *url.URL) bool {
	if strings.HasSuffix(u.Host, ":") {
		return false
	}
	p := u.Port()
	if p == "" {
		return true
	}
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n < 65536
}

// RedirectAllowed says whether an address asked for is one of those registered: the same text, but on the
// loopback any port (RFC 8252 section 7.3).
func RedirectAllowed(registered []string, asked string) bool {
	if slices.Contains(registered, asked) {
		return true
	}
	a, ok := loopback(asked)
	if !ok || !ValidRedirect(asked) {
		return false
	}
	return slices.ContainsFunc(registered, func(r string) bool {
		u, ok := loopback(r)
		if !ok {
			return false
		}
		// The text around the port is the same.
		return strings.Replace(r, "//"+u.Host, "//"+u.Hostname(), 1) == strings.Replace(asked, "//"+a.Host, "//"+a.Hostname(), 1)
	})
}

var hostLabel = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

// ValidOrigin says whether a string is an origin exactly as a browser sends it: https, or http for localhost; a
// host in lower case, in punycode; a port only when it is not the scheme's own; and nothing else.
func ValidOrigin(origin string) bool {
	scheme, rest, ok := strings.Cut(origin, "://")
	if !ok || len(origin) > maxOrigin || scheme != "https" && scheme != "http" {
		return false
	}
	host, port := rest, ""
	if i := strings.LastIndexByte(rest, ':'); i > strings.LastIndexByte(rest, ']') {
		host, port = rest[:i], rest[i+1:]
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port ||
			scheme == "https" && n == 443 || scheme == "http" && n == 80 {
			return false
		}
	}
	if scheme == "http" && host != "localhost" {
		return false
	}
	if v6, ok := strings.CutPrefix(host, "["); ok {
		v6, ok = strings.CutSuffix(v6, "]")
		a, err := netip.ParseAddr(v6)
		return ok && err == nil && a.Is6() && !a.Is4In6() && a.Zone() == "" && a.String() == v6
	}
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if !hostLabel.MatchString(l) {
			return false
		}
	}
	// A browser reads a host that ends in a number as an IPv4 address and writes it in one form.
	if last := labels[len(labels)-1]; strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") {
		a, err := netip.ParseAddr(host)
		return err == nil && a.Is4() && a.String() == host
	}
	return true
}
