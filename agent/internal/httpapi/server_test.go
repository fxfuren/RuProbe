package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruprobe/agent/internal/config"
	"github.com/ruprobe/agent/internal/probe"
	"github.com/ruprobe/agent/internal/queue"
)

func request(t *testing.T, h http.Handler, method, path, body string, code int, out any) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	if w.Code != code {
		t.Fatalf("%s: %d %s", path, w.Code, w.Body)
	}
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			t.Fatal(err)
		}
	}
}

func accept(t *testing.T, h http.Handler, targets ...string) string {
	t.Helper()
	body, _ := json.Marshal(batchRequest{Targets: targets})
	var a batchResponse
	request(t, h, "POST", "/probe/batch", string(body), 202, &a)
	if a.JobID == "" || a.Total != len(targets) {
		t.Fatal(a)
	}
	return a.JobID
}

func state(t *testing.T, h http.Handler, id string) queue.JobState {
	t.Helper()
	var s queue.JobState
	request(t, h, "GET", "/jobs/"+id, "", 200, &s)
	if s.JobID != id {
		t.Fatal(s)
	}
	return s
}

func wait(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
}

func TestFullQueueAPI(t *testing.T) {
	q := queue.New(1, time.Minute)
	defer q.Close()
	h := NewServer(q, config.Config{}).Handler()
	for i := 0; i < 256; i++ {
		accept(t, h, "a.example")
	}
	var response batchResponse
	request(t, h, "POST", "/probe/batch", `{"targets":["b.example"]}`, 503, &response)
	if response.JobID != "" {
		t.Fatal(response)
	}
}

func TestRestart(t *testing.T) {
	fresh := func() http.Handler { return NewServer(queue.New(1, time.Minute), config.Config{}).Handler() }
	old := accept(t, fresh(), "a.example")
	h := fresh()
	id := accept(t, h, "b.example")
	if state(t, h, id).Status != queue.StatusQueued {
		t.Fatal("202 is not completion")
	}
	request(t, h, "GET", "/jobs/"+old, "", 404, nil)
}

func TestInterrupted(t *testing.T) {
	for _, blocked := range []string{"a.example", "b.example"} {
		t.Run(blocked, func(t *testing.T) {
			started := make(chan struct{})
			q := queue.NewWithRunner(1, time.Minute, func(ctx context.Context, o probe.Options) probe.Result {
				if o.Target.Raw == blocked {
					o.OnProbe("fake")
					close(started)
					<-ctx.Done()
				}
				return probe.Result{Target: o.Target.Raw}
			})
			h := NewServer(q, config.Config{}).Handler()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			defer q.Close()
			done := make(chan struct{})
			go func() { q.Run(ctx); close(done) }()
			id := accept(t, h, "a.example", "b.example")
			wait(t, started)
			pending := accept(t, h, "c.example")
			want := 0
			if blocked == "b.example" {
				want = 1
			}
			if s := state(t, h, id); s.Status != queue.StatusRunning || s.Progress.Completed != want {
				t.Fatal(s)
			}
			cancel()
			q.Close()
			wait(t, done)
			s := state(t, h, id)
			if s.Status != queue.StatusFailed || s.Err == "" || s.CurrentProbe != "" || s.Progress.Total != 2 || s.Progress.Completed != want || len(s.Results) != want || (want == 1 && s.Results[0].Target != "a.example") {
				t.Errorf("interrupted: %+v", s)
			}
			if p := state(t, h, pending); p.Status != queue.StatusFailed || p.Progress.Completed != 0 || len(p.Results) != 0 {
				t.Errorf("pending: %+v", p)
			}
			request(t, h, "POST", "/probe/batch", `{"targets":["a.example"]}`, 503, nil)
		})
	}
}

func TestParallelJobs(t *testing.T) {
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	q := queue.NewWithRunner(2, time.Minute, func(ctx context.Context, o probe.Options) probe.Result {
		entered <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return probe.Result{Target: o.Target.Raw}
	})
	h := NewServer(q, config.Config{}).Handler()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer q.Close()
	done := make(chan struct{})
	go func() { q.Run(ctx); close(done) }()
	a := accept(t, h, "a.example")
	b := accept(t, h, "b.example")
	wait(t, entered)
	wait(t, entered)
	q.Close()
	close(release)
	wait(t, done)
	for id, target := range map[string]string{a: "a.example", b: "b.example"} {
		if s := state(t, h, id); s.Status != queue.StatusDone || len(s.Results) != 1 || s.Results[0].Target != target {
			t.Fatal(s)
		}
	}
}
