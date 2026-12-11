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
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				errs[i] = read(i, sources[i], entries)
			}
		})
	}
	go func() { wg.Wait(); close(entries) }()
	for entry := range entries {
		add(entry)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("producer error(s): %w", err)
	}
	return nil
}
