package auth

import (
	"context"
	"sync"
	"time"

	"github.com/iRavenIO/odin/pkg/logx"
)

const (
	// jobTime bounds one job, so that the program can end.
	jobTime = 20 * time.Second
	// slotWait is how long a request waits for a place before it is refused.
	slotWait = 5 * time.Second
)

// Jobs runs the work that must not show in the time of an answer. A request takes its place before it does
// anything, whatever the address, so no job is ever dropped: with no place the request is refused as a whole.
type Jobs struct {
	slots chan struct{}
	all   sync.WaitGroup
}

// NewJobs makes room for atOnce jobs.
func NewJobs(atOnce int) *Jobs { return &Jobs{slots: make(chan struct{}, atOnce)} }

// Wait returns when every job has ended. No request may be running any more.
func (j *Jobs) Wait() { j.all.Wait() }

// place is one job's room. Exactly one of run and release takes effect.
type place struct {
	jobs *Jobs
	used bool
}

func (j *Jobs) reserve(ctx context.Context) (*place, bool) {
	wait, cancel := context.WithTimeout(ctx, slotWait)
	defer cancel()
	select {
	case j.slots <- struct{}{}:
		j.all.Add(1)
		return &place{jobs: j}, true
	case <-wait.Done():
		return nil, false
	}
}

func (p *place) free() {
	<-p.jobs.slots
	p.jobs.all.Done()
}

// release gives back a place that no job took.
func (p *place) release() {
	if !p.used {
		p.used = true
		p.free()
	}
}

// run does the job after the request. A failure is logged by the job's name, which holds nothing of anyone.
func (p *place) run(request context.Context, name logx.Word, job func(context.Context) error) {
	p.used = true
	ctx, cancel := context.WithTimeout(context.WithoutCancel(request), jobTime)
	go func() {
		defer p.free()
		defer cancel()
		defer func() {
			if recover() != nil {
				logx.Event(ctx, "job.failed", logx.Code(name), logx.ErrorKind("panic"))
			}
		}()
		if err := job(ctx); err != nil {
			logx.Event(ctx, "job.failed", logx.Code(name), logx.ErrorKind("job"))
		}
	}()
}
