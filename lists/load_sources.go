package lists

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/0xERR0R/blocky/config"
)

// LoadSources streams entries from concurrent source readers to a single writer.
// A zero limit allows all sources to run. Source failures are collected without
// canceling other readers; the caller decides whether to publish the result.
func LoadSources[T any](ctx context.Context, sources []config.BytesSource, limit uint,
	read func(int, config.BytesSource, chan<- T) error, add func(T),
) error {
	workers := uint(len(sources))
	if limit != 0 {
		workers = min(workers, limit)
	}

	jobs := make(chan int, len(sources))
	for i := range sources {
		jobs <- i
	}
	close(jobs)

	const bufferSize = 1000
	entries := make(chan T, bufferSize)
	errs := make([]error, len(sources))
	var panics loadPanics
	readOne := func(i int) {
		// Keep the worker available for later sources; propagate reader panics
		// on the caller only after the remaining entries have been drained.
		defer panics.capture()
		errs[i] = read(i, sources[i], entries)
	}
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range jobs {
				if err := ctx.Err(); err != nil {
					errs[i] = err

					continue
				}
				readOne(i)
			}
		})
	}
	go func() { wg.Wait(); close(entries) }()
	func() {
		defer panics.capture()
		for entry := range entries {
			add(entry)
		}
	}()
	// If the writer panicked, readers may still be blocked on sends. Discard
	// remaining entries until every reader (including its cleanup) is done.
	for range entries {
	}
	panics.propagate()
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("producer error(s): %w", err)
	}

	return nil
}

type loadPanics struct {
	mu     sync.Mutex
	values []any
}

func (p *loadPanics) capture() {
	if v := recover(); v != nil {
		p.mu.Lock()
		p.values = append(p.values, v)
		p.mu.Unlock()
	}
}

// propagate is called only after every operation using capture has finished.
func (p *loadPanics) propagate() {
	if len(p.values) == 1 {
		panic(p.values[0])
	}
	if len(p.values) > 1 {
		panic(p.values)
	}
}
