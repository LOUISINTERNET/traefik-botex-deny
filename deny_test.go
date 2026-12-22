package traefik_botex_deny

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClientKey(t *testing.T) {
	for _, c := range []struct {
		forwarded, peer string
		hops            int
		want            string
	}{
		{"", "203.0.113.9:4711", 0, "203.0.113.9"},
		{"", "203.0.113.9:4711", 1, "203.0.113.9"},
		{"", "[2001:db8:5::7]:4711", 0, "2001:db8:5:0"},
		{"", "[::ffff:203.0.113.9]:4711", 0, "203.0.113.9"},
		{"203.0.113.9", "10.0.0.1:80", 0, "203.0.113.9"},
		{"203.0.113.9", "10.0.0.1:80", 1, "203.0.113.9"},
		{"192.0.2.1, 203.0.113.9", "10.0.0.1:80", 0, "203.0.113.9"},
		{"203.0.113.9, 198.51.100.1", "10.0.0.1:80", 1, "203.0.113.9"},
		{"192.0.2.1, 203.0.113.9, 198.51.100.1", "10.0.0.1:80", 1, "203.0.113.9"},
		{"2001:db8:1:2:3:4:5:6, 198.51.100.1", "10.0.0.1:80", 1, "2001:db8:1:2"},
		{"2a00::1", "10.0.0.1:80", 0, "2a00:0:0:0"},
		// no address in the client's place names no file
		{"unknown", "10.0.0.1:80", 0, ""},
		{", ", "10.0.0.1:80", 0, ""},
		{"../../etc/passwd", "10.0.0.1:80", 0, ""},
	} {
		if key := Key(Client(c.forwarded, c.peer, c.hops)); key != c.want {
			t.Errorf("%+v: got %q", c, key)
		}
	}
}

func TestDeny(t *testing.T) {
	dir := t.TempDir()
	c := CreateConfig()
	c.Dir, c.ForwardedHops = dir, 1
	h, err := New(context.Background(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), c, "deny@docker")
	if err != nil {
		t.Fatal(err)
	}
	get := func(path, forwarded string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("X-Forwarded-For", forwarded)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	const listed, other = "203.0.113.9, 198.51.100.1", "203.0.113.10, 198.51.100.1"
	want := func(when string, code int, path, forwarded string) {
		t.Helper()
		if w := get(path, forwarded); w.Code != code {
			t.Errorf("%s: %d, want %d", when, w.Code, code)
		}
	}
	want("before", http.StatusOK, "/", listed)
	file := filepath.Join(dir, "203.0.113.9")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	want("listed", http.StatusTooManyRequests, "/", listed)
	want("listed, robots.txt", http.StatusOK, "/robots.txt?x=1", listed)
	want("listed, a path like robots.txt", http.StatusTooManyRequests, "/robots.txt/", listed)
	want("another client", http.StatusOK, "/", other)
	if got := get("/", listed).Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control %q", got)
	}
	// the time of the file: one to come is the end of the block, any other says nothing
	if got := get("/", listed).Header().Get("Retry-After"); got != "" {
		t.Errorf("Retry-After %q for a file of just now", got)
	}
	end := time.Now().Add(10 * time.Minute)
	if err := os.Chtimes(file, end, end); err != nil {
		t.Fatal(err)
	}
	if got := get("/", listed).Header().Get("Retry-After"); got != "600" && got != "599" {
		t.Errorf("Retry-After %q ten minutes before the end", got)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	want("taken off the list", http.StatusOK, "/", listed)
}

func TestNewRefuses(t *testing.T) {
	for _, bad := range []Config{{Dir: "relative"}, {Dir: "/botex-deny", ForwardedHops: -1}} {
		if _, err := New(context.Background(), nil, &bad, "deny@docker"); err == nil {
			t.Errorf("%+v is taken", bad)
		}
	}
}
