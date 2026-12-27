//go:build integration

package app

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// The failure tests stop a store for one Heimdall only: it reaches the store through a proxy of the test, and
// the stack is never stopped under others.

const (
	storeAnswers = iota
	storeLeaderless
	storeSilent
)

// smallStore is in front of the first rqlite node. Without a leader it still answers reads that ask for none.
type smallStore struct {
	mode atomic.Int32
	url  string
}

func storeProxy(t *testing.T, urls string) *smallStore {
	t.Helper()
	target, err := url.Parse(strings.Split(urls, ",")[0])
	require.NoError(t, err)
	p := &smallStore{}
	forward := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(target) }}
	done := make(chan struct{})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p.mode.Load() {
		case storeSilent:
			_, _ = io.Copy(io.Discard, r.Body) // or the end of the call is not seen
			select {
			case <-r.Context().Done():
			case <-done:
			}
			return
		case storeLeaderless:
			if r.URL.Path != "/db/query" || r.URL.Query().Get("level") != "none" {
				http.Error(w, "leader not found", http.StatusServiceUnavailable)
				return
			}
		}
		forward.ServeHTTP(w, r)
	})}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = server.Serve(l) }()
	t.Cleanup(func() { close(done); _ = server.Close() })
	at := *target
	at.Host, at.Path = l.Addr().String(), ""
	p.url = at.String()
	return p
}

// wire is in front of the cache. Cut, it drops what is open and whatever comes.
type wire struct {
	mu   sync.Mutex
	down bool
	open []net.Conn
	url  string
}

func cacheProxy(t *testing.T, address string) *wire {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	p := &wire{url: l.Addr().String()}
	target := address
	if u, err := url.Parse(address); err == nil && u.Host != "" {
		target = u.Host
		u.Host = p.url
		p.url = u.String()
	}
	go func() {
		for {
			from, err := l.Accept()
			if err != nil {
				return
			}
			p.mu.Lock()
			to, err := net.Dial("tcp", target)
			if p.down || err != nil {
				_ = from.Close()
				if err == nil {
					_ = to.Close()
				}
			} else {
				p.open = append(p.open, from, to)
				go pipe(to, from)
				go pipe(&announced{from, target, l.Addr().String()}, to)
			}
			p.mu.Unlock()
		}
	}()
	t.Cleanup(func() { _ = l.Close(); p.cut(true) })
	return p
}

// announced makes the cache, a cluster of one, name the proxy as its address: or the client would go past it.
type announced struct {
	net.Conn
	real, proxy string
}

func (a *announced) Write(b []byte) (int, error) {
	host, port, _ := net.SplitHostPort(a.real)
	_, ours, _ := net.SplitHostPort(a.proxy)
	// Only the port in the list of shards or slots: anything else in an answer has its length before it.
	out := b
	for _, before := range []string{"port\r\n:", host + "\r\n:"} {
		out = bytes.ReplaceAll(out, []byte(before+port+"\r\n"), []byte(before+ours+"\r\n"))
	}
	if _, err := a.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(b), nil
}

func pipe(to, from net.Conn) {
	_, _ = io.Copy(to, from)
	_ = to.Close()
	_ = from.Close()
}

func (p *wire) cut(down bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.down = down
	if down {
		for _, c := range p.open {
			_ = c.Close()
		}
		p.open = nil
	}
}
