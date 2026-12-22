// Package traefik_botex_deny is a middleware for the Traefik proxy that refuses the clients listed in a
// directory.
//
// A listed client is an empty file named after it: its IPv4 address, or the first four groups of its IPv6
// /64 network. The middleware looks for the file on every request and answers with status 429 if it is there.
// Nothing is reloaded, and nobody is refused if the directory is missing. The botex daemon keeps such a
// directory (botex watch -action traefik-deny), and so can anything else that creates and removes files.
package traefik_botex_deny

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config is what the middleware is given in Traefik's configuration.
type Config struct {
	// Dir is the directory of listed clients, as Traefik sees it.
	Dir string `json:"dir,omitempty"`
	// ForwardedHops is the number of addresses at the end of X-Forwarded-For that proxies in front of Traefik
	// added after the client's. It has to be the -forwarded-hops of botex watch, or the two mean different
	// clients.
	ForwardedHops int `json:"forwardedHops,omitempty"`
}

// CreateConfig returns the configuration that Traefik fills in.
func CreateConfig() *Config { return &Config{Dir: "/botex-deny"} }

// Deny is the middleware.
type Deny struct {
	next http.Handler
	dir  string
	hops int
}

// New makes the middleware for Traefik.
func New(_ context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	if !filepath.IsAbs(config.Dir) {
		return nil, fmt.Errorf("%s: dir %q: want a path from the root", name, config.Dir)
	}
	if config.ForwardedHops < 0 {
		return nil, fmt.Errorf("%s: forwardedHops %d: want 0 or more", name, config.ForwardedHops)
	}
	return &Deny{next: next, dir: config.Dir, hops: config.ForwardedHops}, nil
}

func (d *Deny) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// a refused robots.txt has search engines leave the whole site alone, not this client only
	if until, listed := d.listed(r); listed && r.URL.Path != "/robots.txt" {
		// a refusal is meant for this client alone: no proxy or CDN may keep it for others
		w.Header().Set("Cache-Control", "no-store")
		// a time to come is when the client is taken off the list; other files just have the time they were made
		if left := time.Until(until); left > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(int64((left+time.Second-1)/time.Second), 10))
		}
		http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
		return
	}
	d.next.ServeHTTP(w, r)
}

// listed tells whether the client of a request is listed, and the modification time of its file.
func (d *Deny) listed(r *http.Request) (time.Time, bool) {
	key := Key(Client(r.Header.Get("X-Forwarded-For"), r.RemoteAddr, d.hops))
	if key == "" {
		return time.Time{}, false
	}
	st, err := os.Stat(filepath.Join(d.dir, key))
	if err != nil || st.IsDir() {
		return time.Time{}, false
	}
	return st.ModTime(), true
}

// Client is the client of a request: in X-Forwarded-For the address before the ones that the proxies added,
// and the first if there are not that many. Traefik passes the header on only from proxies it trusts.
// Without the header the client is the peer. The result is not valid if there is no address in that place.
func Client(forwarded, peer string, hops int) netip.Addr {
	s := peer
	if forwarded != "" {
		chain := strings.Split(forwarded, ",")
		i := len(chain) - 1 - hops
		if i < 0 {
			i = 0
		}
		s = strings.TrimSpace(chain[i])
	} else if host, _, err := net.SplitHostPort(peer); err == nil {
		s = host
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

// Key is the name of the file a client is listed by: its IPv4 address, or the first four groups of its IPv6
// /64. It is empty for an address that is not valid.
func Key(a netip.Addr) string {
	switch {
	case a.Is4():
		return a.String()
	case a.Is6():
		b := a.As16()
		return fmt.Sprintf("%x:%x:%x:%x", int(b[0])<<8|int(b[1]), int(b[2])<<8|int(b[3]), int(b[4])<<8|int(b[5]), int(b[6])<<8|int(b[7]))
	}
	return ""
}
