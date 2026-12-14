package probe

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func localHTTPS(t *testing.T, handler http.HandlerFunc) (Options, *x509.CertPool) {
	t.Helper()
	s := httptest.NewTLSServer(handler)
	t.Cleanup(s.Close)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	target, err := ParseTarget("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return Options{Target: target, Port: portOf(t, s.Listener), Kinds: []Kind{KindTLSFull}}, roots
}

func TestHTTPSBeforeDeadline(t *testing.T) {
	var calls atomic.Int32
	o, roots := localHTTPS(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodHead {
			t.Errorf("method: %s", r.Method)
		}
		w.WriteHeader(200)
	})
	o.Kinds = append(o.Kinds, KindTCP, KindUDP)
	o.Timeout = time.Second
	r := run(t.Context(), o, roots, func(ctx context.Context, _ string, _ int, _ string, _ time.Duration) *UDPFacts {
		<-ctx.Done()
		return &UDPFacts{Error: ctx.Err().Error()}
	})
	if f := r.Facts.TLSFull; f == nil || f.HTTPStatus != 200 || calls.Load() != 1 || len(r.Errors) != 0 || r.Facts.UDP.Error != context.DeadlineExceeded.Error() {
		t.Fatalf("https=%+v calls=%d errors=%v", f, calls.Load(), r.Errors)
	}
}

func TestHTTPSOnly(t *testing.T) {
	for _, status := range []int{302, 403, 404, 500} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			o, roots := localHTTPS(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", "/other")
				w.WriteHeader(status)
			})
			r := run(t.Context(), o, roots, nil)
			if f := r.Facts.TLSFull; f == nil || f.HTTPStatus != status || f.Error != "" || r.Facts.TCP != nil {
				t.Fatalf("result: %+v", f)
			}
		})
	}
}

func TestHTTPSNotStarted(t *testing.T) {
	o, roots := localHTTPS(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") })
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	r := run(ctx, o, roots, nil)
	if r.Facts.TLSFull != nil || len(r.Errors) != 1 || r.Errors[0] != "skipped: tls_full: overall deadline exceeded" {
		t.Fatalf("result: %+v", r)
	}
	r = run(t.Context(), o, x509.NewCertPool(), nil)
	if f := r.Facts.TLSFull; f == nil || f.Error == "" || f.TLSHandshake || len(r.Errors) != 0 {
		t.Fatalf("untrusted: %+v", f)
	}
}

func TestHTTPSCancelDuringRead(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	o, roots := localHTTPS(t, func(_ http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	})
	start := time.Now()
	r := run(ctx, o, roots, nil)
	if f := r.Facts.TLSFull; f == nil || !f.TLSHandshake || f.Error == "" || len(r.Errors) != 0 || time.Since(start) >= 3*time.Second {
		t.Fatalf("canceled: %+v", f)
	}
}
