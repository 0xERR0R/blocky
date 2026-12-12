package lists

import (
	"context"
	"errors"
	"os"
	"testing"
	"testing/synctest"

	"github.com/0xERR0R/blocky/config"
)

func TestLoadSourcesConcurrency(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit uint
		want  int
	}{{"bounded", 2, 2}, {"unlimited", 0, 3}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started := make(chan int, 3)
				release := make(chan struct{})
				done := make(chan error, 1)
				var consumed int
				go func() {
					done <- LoadSources(t.Context(), make([]config.BytesSource, 3), tc.limit, func(i int, _ config.BytesSource, ch chan<- int) error {
						started <- i
						<-release
						ch <- i

						return nil
					}, func(int) { consumed++ })
				}()
				synctest.Wait()
				if got := len(started); got != tc.want {
					t.Errorf("started %d sources, want %d", got, tc.want)
				}
				close(release)
				if err := <-done; err != nil || consumed != 3 {
					t.Fatalf("consumed %d entries, err %v", consumed, err)
				}
			})
		})
	}
}

func TestLoadSourcesSkippedReadPreservesFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	read := func(i int, _ config.BytesSource, _ chan<- int) error {
		if i != 0 {
			t.Error("started a queued read after cancellation")
		}
		cancel()

		return os.ErrNotExist
	}
	err := LoadSources(ctx, make([]config.BytesSource, 2), 1, read, func(int) {})
	if !errors.Is(err, os.ErrNotExist) || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected missing source and cancellation, got %v", err)
	}
}

func TestLoadSourcesLateCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	read := func(_ int, _ config.BytesSource, ch chan<- int) error {
		ch <- 1

		return nil
	}
	if err := LoadSources(ctx, make([]config.BytesSource, 1), 1, read, func(int) { cancel() }); err != nil {
		t.Fatalf("complete load discarded: %v", err)
	}
}

func TestLoadSourcesReaderPanic(t *testing.T) {
	var consumed int
	defer func() {
		if p := recover(); p != "reader panic" || consumed != 1 {
			t.Errorf("recovered %v after consuming %d entries", p, consumed)
		}
	}()
	read := func(i int, _ config.BytesSource, ch chan<- int) error {
		if i == 0 {
			panic("reader panic")
		}
		ch <- i

		return nil
	}
	_ = LoadSources(t.Context(), make([]config.BytesSource, 2), 1, read, func(int) { consumed++ })
}

func TestLoadSourcesWriterPanic(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cleaned := make(chan struct{})
	read := func(_ int, _ config.BytesSource, ch chan<- int) error {
		defer close(cleaned)
		for i := range cap(ch) + 2 {
			select {
			case ch <- i:
			case <-ctx.Done():
				return ctx.Err()
			}
		}

		return nil
	}
	calls := 0
	defer func() {
		if p := recover(); p != "writer panic" || calls != 1 {
			t.Errorf("panic %v after %d writer calls", p, calls)
		}
		select {
		case <-cleaned:
		default:
			t.Error("writer panic propagated before reader cleanup")
		}
	}()
	_ = LoadSources(ctx, make([]config.BytesSource, 1), 1, read, func(int) { calls++; panic("writer panic") })
}
