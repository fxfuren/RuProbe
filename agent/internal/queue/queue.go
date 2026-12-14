// Package queue реализует эфемерную очередь заданий агента.
//
// Состояние намеренно живёт только в памяти (вариант B из плана): история
// хранится в SQLite на стороне Python. При рестарте агента in-flight задания
// теряются, и это допустимо — Python обязан пометить такие проверки упавшими.
package queue

import (
	"context"
	"crypto/rand"
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/ruprobe/agent/internal/probe"
)

// Status — состояние задания.
type Status string

const (
	StatusQueued  Status = "queued"
	StatusRunning Status = "running"
	StatusDone    Status = "done"
	StatusFailed  Status = "failed"
)

// Volume — запрос батча от бота.
type Volume struct {
	Targets         []string     `json:"targets"`
	Probes          []probe.Kind `json:"probes"`
	TimeoutMS       int          `json:"timeout_ms"`
	Port            int          `json:"port"`
	ThroughputBytes int64        `json:"throughput_bytes"`
	NeighborLimit   int          `json:"neighbor_limit"`
	NeighborScope   string       `json:"neighbor_scope"`
	// ExpandLimit ограничивает разворачивание диапазонов: /29 разворачивается
	// целиком, /16 — только до лимита.
	ExpandLimit int `json:"expand_limit"`
}

// Progress — сколько целей уже обработано.
type Progress struct {
	Completed int `json:"completed"`
	Total     int `json:"total"`
}

// JobState — наблюдаемое состояние задания.
type JobState struct {
	JobID        string         `json:"job_id"`
	Status       Status         `json:"status"`
	Progress     Progress       `json:"progress"`
	CurrentProbe string         `json:"current_probe,omitempty"`
	Results      []probe.Result `json:"results"`
	Err          string         `json:"error,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
	// TTL — момент, после которого завершённое задание можно выбросить.
	tTL time.Time
}

// ErrNotFound — задание неизвестно (в т.ч. потеряно при рестарте агента).
var ErrNotFound = errors.New("job not found")

// Queue — пул воркеров с состоянием под RWMutex.
type Queue struct {
	runTarget func(context.Context, probe.Options) probe.Result
	mu        sync.RWMutex
	jobs      map[string]*JobState
	ch        chan *job
	ttl       time.Duration
	closed    bool

	workers int
}

type job struct {
	id     string
	volume Volume
}

// New создаёт очередь с заданным числом воркеров и TTL завершённых заданий.
func New(workers int, ttl time.Duration) *Queue {
	return NewWithRunner(workers, ttl, probe.Run)
}

// NewWithRunner задаёт исполнитель одной цели для конкретной очереди.
func NewWithRunner(workers int, ttl time.Duration, run func(context.Context, probe.Options) probe.Result) *Queue {
	if workers < 1 {
		workers = 4
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	q := &Queue{
		runTarget: run,
		jobs:      make(map[string]*JobState),
		ch:        make(chan *job, 256),
		ttl:       ttl,
		workers:   workers,
	}
	return q
}

// Run ждёт завершения воркеров. Close даёт доработать, отмена прерывает задания.
func (q *Queue) Run(ctx context.Context) {
	stop := context.AfterFunc(ctx, q.Close)
	defer stop()
	var wg sync.WaitGroup
	for i := 0; i < q.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q.worker(ctx)
		}()
	}
	sweepCtx, cancel := context.WithCancel(ctx)
	swept := make(chan struct{})
	go func() {
		defer close(swept)
		q.sweeper(sweepCtx)
	}()
	wg.Wait()
	cancel()
	<-swept
}

// Submit ставит батч в очередь и возвращает идентификатор задания.
func (q *Queue) Submit(volume Volume) (string, error) {
	state, err := q.Accept(volume)
	return state.JobID, err
}

// Accept возвращает снимок на момент приёма, независимо от скорости воркера и TTL.
func (q *Queue) Accept(volume Volume) (JobState, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return JobState{}, errors.New("queue closed")
	}
	id := rand.Text()
	total := len(expandTargets(volume))
	state := &JobState{
		JobID:     id,
		Status:    StatusQueued,
		Progress:  Progress{Total: total},
		Results:   []probe.Result{},
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	select {
	case q.ch <- &job{id: id, volume: volume}:
		q.jobs[id] = state
		return snapshot(state), nil
	default:
		return JobState{}, errors.New("queue full")
	}
}

// Get возвращает снимок состояния задания.
func (q *Queue) Get(id string) (JobState, error) {
	q.mu.RLock()
	defer q.mu.RUnlock()
	state, ok := q.jobs[id]
	if !ok {
		return JobState{}, ErrNotFound
	}
	return snapshot(state), nil
}

// Close останавливает приём заданий. Уже выданные идентификаторы остаются
// доступными до истечения TTL, чтобы бот успел забрать результат.
func (q *Queue) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	q.closed = true
	close(q.ch)
}

func (q *Queue) worker(ctx context.Context) {
	for j := range q.ch {
		q.setRunning(j.id)
		results := q.execute(ctx, j.volume, j.id, func(done int) {
			q.setProgress(j.id, done)
		})
		q.finish(j.id, results, ctx.Err())
		log.Printf("job=%s published_at=%s results=%d", j.id, time.Now().UTC().Format(time.RFC3339Nano), len(results))
	}
}

// execute прогоняет все цели батча. Цели обрабатываются последовательно внутри
// задания, параллелизм даётся пулом воркеров: так один большой диапазон не
// вытесняет остальные задания.
func (q *Queue) execute(ctx context.Context, volume Volume, jobID string, onDone func(int)) []probe.Result {
	targets := expandTargets(volume)
	timeout := time.Duration(volume.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	// Неизвестные зонды игнорируем: лучше меньше данных, чем отказ батча.
	// Фильтрация в новый срез: мутация при итерации пропускала элементы.
	kinds := make([]probe.Kind, 0, len(volume.Probes))
	for _, k := range volume.Probes {
		if k.Valid() {
			kinds = append(kinds, k)
		}
	}

	results := make([]probe.Result, 0, len(targets))
	started := time.Now()
	log.Printf("job=%s start targets=%d timeout=%s", jobID, len(targets), timeout)
	defer func() {
		log.Printf("job=%s end results=%d elapsed=%s context=%v", jobID, len(results), time.Since(started), ctx.Err())
	}()
	for i, raw := range targets {
		select {
		case <-ctx.Done():
			return results
		default:
		}
		target, err := probe.ParseTarget(raw)
		if err != nil {
			log.Printf("job=%s item=%d invalid_target", jobID, i+1)
			results = append(results, probe.Result{
				Target: raw,
				Kind:   string(probe.TargetUnknown),
				Errors: []string{err.Error()},
			})
			onDone(i + 1)
			continue
		}
		itemStart := time.Now()
		result := q.runTarget(ctx, probe.Options{
			Target:          target,
			Kinds:           kinds,
			Port:            volume.Port,
			Timeout:         timeout,
			ThroughputBytes: volume.ThroughputBytes,
			NeighborLimit:   volume.NeighborLimit,
			NeighborScope:   volume.NeighborScope,
			OnProbe: func(name string) {
				log.Printf("job=%s item=%d start=%s elapsed=%s", jobID, i+1, name, time.Since(itemStart))
				q.setCurrentProbe(jobID, name)
			},
			OnProbeDone: func(k probe.Kind, duration time.Duration, reason string) {
				log.Printf("job=%s item=%d end=%s duration=%s reason=%q", jobID, i+1, k, duration, reason)
			},
		})
		if ctx.Err() != nil {
			return results
		}
		if tcp := result.Facts.TCP; tcp != nil {
			log.Printf("job=%s item=%d tcp_connected=%t", jobID, i+1, tcp.Connected)
		}
		for _, msg := range result.Errors {
			if strings.HasPrefix(msg, "skipped: ") {
				log.Printf("job=%s item=%d %q", jobID, i+1, msg)
			}
		}
		log.Printf("job=%s item=%d done elapsed=%s errors_and_skips=%d", jobID, i+1, time.Since(itemStart), len(result.Errors))
		results = append(results, result)
		onDone(i + 1)
	}
	return results
}

// expandTargets разворачивает CIDR/диапазоны в отдельные цели.
func expandTargets(volume Volume) []string {
	limit := volume.ExpandLimit
	if limit <= 0 {
		limit = 32
	}
	var out []string
	for _, raw := range volume.Targets {
		t, err := probe.ParseTarget(raw)
		if err != nil {
			// Оставляем как есть: ошибка разбора станет результатом с пояснением.
			out = append(out, raw)
			continue
		}
		switch t.Kind {
		case probe.TargetCIDR:
			out = append(out, t.Expand(limit)...)
		default:
			out = append(out, raw)
		}
	}
	return out
}

func (q *Queue) setRunning(id string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if s, ok := q.jobs[id]; ok {
		s.Status = StatusRunning
		s.UpdatedAt = time.Now().UTC()
	}
}

func (q *Queue) setProgress(id string, completed int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if s, ok := q.jobs[id]; ok {
		s.Progress.Completed = completed
		s.UpdatedAt = time.Now().UTC()
	}
}

func (q *Queue) setCurrentProbe(id string, name string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if s, ok := q.jobs[id]; ok {
		s.CurrentProbe = name
		s.UpdatedAt = time.Now().UTC()
	}
}

func (q *Queue) finish(id string, results []probe.Result, err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	s, ok := q.jobs[id]
	if !ok {
		return
	}
	s.Status = StatusDone
	if err != nil {
		s.Status = StatusFailed
		s.Err = err.Error()
	} else if len(results) == 0 || len(results) != s.Progress.Total {
		s.Status = StatusFailed
		s.Err = "incomplete results"
	}
	s.CurrentProbe = ""
	s.Results = results
	s.Progress.Completed = len(results)
	s.UpdatedAt = time.Now().UTC()
	s.tTL = s.UpdatedAt.Add(q.ttl)
}

// sweeper выбрасывает завершённые задания после TTL. Незавершённые не трогает:
// их потеря видна боту как timeout опроса, и это честнее молчаливого удаления.
func (q *Queue) sweeper(ctx context.Context) {
	ticker := time.NewTicker(minDuration(q.ttl/4, 30*time.Second))
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			q.sweep(now.UTC())
		}
	}
}

func (q *Queue) sweep(now time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for id, s := range q.jobs {
		if s.tTL.IsZero() {
			continue
		}
		if now.After(s.tTL) {
			delete(q.jobs, id)
		}
	}
}

func snapshot(s *JobState) JobState {
	out := *s
	out.Results = append([]probe.Result{}, s.Results...)
	return out
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
