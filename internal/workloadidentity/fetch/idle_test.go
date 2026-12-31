package fetch

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// lockedBuffer is a bytes.Buffer several goroutines may use.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// A connection ends with its response, so nothing that arrives later is read, or logged.
func TestAConnectionEndsWithItsResponse(t *testing.T) {
	const late = "text after the response"
	logged := &lockedBuffer{}
	output := log.Writer()
	log.SetOutput(logged)
	t.Cleanup(func() { log.SetOutput(output) })
	done := make(chan struct{})
	s := oneSite(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			close(done)
			return
		}
		_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n" + keySet)
		_ = rw.Flush()
		go func() {
			defer close(done)
			defer func() { _ = conn.Close() }()
			time.Sleep(100 * time.Millisecond)
			_, _ = conn.Write([]byte(late))
			time.Sleep(200 * time.Millisecond)
		}()
	})
	if r, err := s.fetcher().Get(context.Background(), keysURL, KeySetLimit, ""); err != nil || string(r.Body) != keySet {
		t.Fatalf("body %q, err %v", r.Body, err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the server never finished")
	}
	if all := logged.String(); strings.Contains(all, late) {
		t.Fatalf("read and logged after the response: %s", all)
	}
}
