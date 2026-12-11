package lists

import (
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
