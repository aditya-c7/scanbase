package engine

import (
	"runtime"
	"sync"
	"sync/atomic"
)

// parallel runs fn(i) for i in [0,n) on a bounded worker pool. Callers write
// results by index, which keeps output order independent of scheduling.
func parallel(n, workers int, fn func(int)) {
	if workers <= 0 {
		workers = min(runtime.GOMAXPROCS(0), 16)
	}
	workers = min(workers, n)
	if workers <= 1 {
		for i := 0; i < n; i++ {
			fn(i)
		}
		return
	}
	var next atomic.Int64
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				fn(i)
			}
		}()
	}
	wg.Wait()
}

// Progress is a live, concurrency-safe view of a running scan.
type Progress struct {
	Total    atomic.Int64
	Files    atomic.Int64
	Findings atomic.Int64
	engine   atomic.Value
}

// Engine returns the engine currently running.
func (p *Progress) Engine() string {
	s, _ := p.engine.Load().(string)
	return s
}

func (p *Progress) setEngine(s string) {
	if p != nil {
		p.engine.Store(s)
	}
}

func (p *Progress) add(files, findings int) {
	if p != nil {
		p.Files.Add(int64(files))
		p.Findings.Add(int64(findings))
	}
}
