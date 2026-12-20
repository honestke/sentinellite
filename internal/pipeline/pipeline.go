// Package pipeline takes parsed events through masking and detection into storage.
package pipeline

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/honestke/sentinellite/internal/event"
	"github.com/honestke/sentinellite/internal/mask"
	"github.com/honestke/sentinellite/internal/rules"
	"github.com/honestke/sentinellite/internal/store"
)

// ErrBusy means the queue is full: ingest answers 503 so agents back off and retry,
// instead of the server buffering without limit.
var ErrBusy = errors.New("pipeline queue is full")

// Notifier receives alerts.
type Notifier interface {
	Send(ctx context.Context, a rules.Alert) error
}

// Stats are exported as Prometheus metrics.
type Stats struct {
	Received     atomic.Int64
	Stored       atomic.Int64
	Rejected     atomic.Int64
	StoreErrors  atomic.Int64
	AlertsFired  atomic.Int64
	NotifyErrors atomic.Int64
}

// Pipeline batches events into the store and runs detection on them.
type Pipeline struct {
	store      store.Store
	engine     *rules.Engine
	notifiers  []Notifier
	queue      chan event.Event
	alerts     chan rules.Alert
	batchSize  int
	flushEvery time.Duration
	log        *slog.Logger
	Stats      Stats
	wg         sync.WaitGroup
}

// New builds a pipeline; queue bounds the number of events waiting for storage.
func New(st store.Store, en *rules.Engine, notifiers []Notifier, queue int, log *slog.Logger) *Pipeline {
	return &Pipeline{
		store: st, engine: en, notifiers: notifiers, log: log,
		queue: make(chan event.Event, queue), alerts: make(chan rules.Alert, 1000),
		batchSize: 5000, flushEvery: time.Second,
	}
}

// Submit masks, evaluates and queues events. Detection runs before queueing, so an
// attack is still detected even if storage is slow.
func (p *Pipeline) Submit(events []event.Event) error {
	if cap(p.queue)-len(p.queue) < len(events) {
		p.Stats.Rejected.Add(int64(len(events)))
		return ErrBusy
	}
	for i := range events {
		e := &events[i]
		e.Message = mask.Text(e.Message)
		mask.Fields(e.Fields)
		for _, a := range p.engine.Process(e) {
			p.Stats.AlertsFired.Add(1)
			select {
			case p.alerts <- a:
			default:
				p.log.Error("alert queue full, alert dropped", "rule", a.RuleID, "group", a.Group)
			}
		}
		select {
		case p.queue <- *e:
		default:
			p.Stats.Rejected.Add(1)
			return ErrBusy
		}
	}
	p.Stats.Received.Add(int64(len(events)))
	return nil
}

// Run processes until ctx is cancelled, then flushes what is queued.
func (p *Pipeline) Run(ctx context.Context) {
	p.wg.Add(2)
	go p.writeLoop(ctx)
	go p.alertLoop(ctx)
	sweep := time.NewTicker(time.Minute)
	defer sweep.Stop()
	for {
		select {
		case <-ctx.Done():
			p.wg.Wait()
			return
		case <-sweep.C:
			p.engine.Sweep()
		}
	}
}

func (p *Pipeline) writeLoop(ctx context.Context) {
	defer p.wg.Done()
	batch := make([]event.Event, 0, p.batchSize)
	tick := time.NewTicker(p.flushEvery)
	defer tick.Stop()
	flush := func() {
		if len(batch) == 0 {
			return
		}
		for attempt := 0; ; attempt++ {
			wctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			err := p.store.InsertEvents(wctx, batch)
			cancel()
			if err == nil {
				p.Stats.Stored.Add(int64(len(batch)))
				break
			}
			p.Stats.StoreErrors.Add(1)
			p.log.Error("storing events failed", "err", err, "events", len(batch), "attempt", attempt+1)
			if attempt >= 4 {
				p.log.Error("giving up on batch", "events", len(batch))
				break
			}
			time.Sleep(time.Duration(1<<attempt) * 200 * time.Millisecond)
		}
		batch = batch[:0]
	}
	for {
		select {
		case e := <-p.queue:
			batch = append(batch, e)
			if len(batch) >= p.batchSize {
				flush()
			}
		case <-tick.C:
			flush()
		case <-ctx.Done():
			for {
				select {
				case e := <-p.queue:
					batch = append(batch, e)
				default:
					flush()
					return
				}
			}
		}
	}
}

func (p *Pipeline) alertLoop(ctx context.Context) {
	defer p.wg.Done()
	handle := func(a rules.Alert) {
		actx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := p.store.InsertAlert(actx, a); err != nil {
			p.log.Error("storing alert failed", "err", err, "rule", a.RuleID)
		}
		p.log.Warn("alert", "rule", a.RuleID, "severity", a.Severity, "group", a.Group, "count", a.Count)
		for _, n := range p.notifiers {
			if err := n.Send(actx, a); err != nil {
				p.Stats.NotifyErrors.Add(1)
				p.log.Error("sending alert failed", "err", err, "rule", a.RuleID)
			}
		}
	}
	for {
		select {
		case a := <-p.alerts:
			handle(a)
		case <-ctx.Done():
			for {
				select {
				case a := <-p.alerts:
					handle(a)
				default:
					return
				}
			}
		}
	}
}
