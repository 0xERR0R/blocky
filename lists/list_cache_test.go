package lists

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"

	"github.com/0xERR0R/blocky/cache/stringcache"
	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/evt"
	"github.com/0xERR0R/blocky/lists/parsers"
	"github.com/0xERR0R/blocky/log"
	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/mock"

	. "github.com/0xERR0R/blocky/helpertest"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func TestCancelBlockedListProducer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		hosts := make(chan string)
		done := make(chan error, 1)
		source := &textOpener{source: config.TextBytesSource("blocked.example")}
		go func() { done <- (&ListCache{}).parseFile(ctx, source, hosts) }()

		synctest.Wait() // The producer has a host to send, but no consumer started.
		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected cancellation, got %v", err)
			}
		default:
			<-hosts // Release the stranded producer before failing the test.
			t.Fatal("producer still needs a consumer after cancellation")
		}
	})
}

type panicFirstGroupCache struct {
	stringcache.GroupedStringCache

	failedGroup string
}

func (c *panicFirstGroupCache) Refresh(group string) stringcache.GroupFactory {
	if c.failedGroup == "" {
		c.failedGroup = group
		panic("group panic")
	}

	return c.GroupedStringCache.Refresh(group)
}

func TestGroupPanicIsolation(t *testing.T) {
	for _, operation := range []string{"refresh", "seed"} {
		t.Run(operation, func(t *testing.T) {
			cache := &panicFirstGroupCache{GroupedStringCache: stringcache.NewInMemoryGroupedStringCache()}
			b := &ListCache{groupedCache: cache, refreshSem: make(chan struct{}, 1), groupSources: map[string][]config.BytesSource{
				"a": {config.TextBytesSource("a.example")}, "b": {config.TextBytesSource("b.example")},
			}}
			b.cfg.Downloads.CachePath = t.TempDir()
			defer func() {
				if p := recover(); p != "group panic" {
					t.Fatalf("unexpected panic: %v", p)
				}
				for group := range b.groupSources {
					if group != cache.failedGroup && cache.ElementCount(group) != 1 {
						t.Errorf("healthy group %s not published", group)
					}
				}
			}()
			if operation == "seed" {
				b.seedFromDisk(t.Context())
			} else {
				_ = b.Refresh(t.Context())
			}
		})
	}
}

var _ = Describe("ListCache", func() {
	var (
		tmpDir                         *TmpFolder
		emptyFile, file1, file2, file3 *TmpFile
		server1, server2, server3      *httptest.Server

		sut       *ListCache
		sutConfig config.SourceLoading

		listCacheType  ListCacheType
		lists          map[string][]config.BytesSource
		downloader     FileDownloader
		mockDownloader *MockFileDownloader
		ctx            context.Context
		cancelFn       context.CancelFunc
		err            error
		expectFail     bool
	)

	BeforeEach(func() {
		expectFail = false
		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)

		listCacheType = ListCacheTypeDenylist

		sutConfig, err = config.WithDefaults[config.SourceLoading]()
		Expect(err).Should(Succeed())

		sutConfig.RefreshPeriod = -1

		downloader = NewDownloader(config.Downloader{}, nil)
		mockDownloader = nil

		server1 = TestServer("blocked1.com\nblocked1a.com\n192.168.178.55")
		server2 = TestServer("blocked2.com")
		server3 = TestServer("blocked3.com\nblocked1a.com")

		tmpDir = NewTmpFolder("ListCache")
		DeferCleanup(tmpDir.Clean)

		emptyFile = tmpDir.CreateStringFile("empty", "#empty file")
		emptyFile = tmpDir.CreateStringFile("empty", "#empty file")
		file1 = tmpDir.CreateStringFile("file1", "blocked1.com", "blocked1a.com")
		file2 = tmpDir.CreateStringFile("file2", "blocked2.com")
		file3 = tmpDir.CreateStringFile("file3", "blocked3.com", "blocked1a.com")
	})

	JustBeforeEach(func() {
		Expect(lists).ShouldNot(BeNil(), "bad test: forgot to set `lists`")

		if mockDownloader != nil {
			downloader = mockDownloader
		}

		sut, err = NewListCache(ctx, listCacheType, sutConfig, lists, downloader)
		if expectFail {
			Expect(err).Should(HaveOccurred())
		} else {
			Expect(err).Should(Succeed())
		}
	})

	Describe("List cache and matching", func() {
		When("No lists are configured", func() {
			BeforeEach(func() {
				lists = map[string][]config.BytesSource{}
			})

			It("should not match anything", func() {
				Expect(sut.Match("google.com", []string{"gr1"})).Should(BeEmpty())
			})
		})

		When("List is empty", func() {
			BeforeEach(func() {
				lists = map[string][]config.BytesSource{
					"gr0": config.NewBytesSources(emptyFile.Path),
				}
			})

			When("Query with empty", func() {
				It("should not panic", func() {
					group := sut.Match("", []string{"gr0"})
					Expect(group).Should(BeEmpty())
				})
			})

			It("should not match anything", func() {
				group := sut.Match("google.com", []string{"gr1"})
				Expect(group).Should(BeEmpty())
			})
		})
		When("List becomes empty on refresh", func() {
			BeforeEach(func() {
				mockDownloader = NewMockFileDownloader(GinkgoT())
				// First call during initialization
				mockDownloader.On("DownloadFile", mock.Anything, mock.Anything).
					Return(io.NopCloser(strings.NewReader("blocked1.com")), nil).Once()
				// Second call during refresh
				mockDownloader.On("DownloadFile", mock.Anything, mock.Anything).
					Return(io.NopCloser(strings.NewReader("# nothing")), nil).Once()

				lists = map[string][]config.BytesSource{
					"gr1": {mockListSource()},
				}
			})

			It("should delete existing elements from group cache", func(ctx context.Context) {
				group := sut.Match("blocked1.com", []string{"gr1"})
				Expect(group).Should(HaveKey("gr1"))

				err := sut.refresh(ctx)
				Expect(err).Should(Succeed())

				group = sut.Match("blocked1.com", []string{"gr1"})
				Expect(group).Should(BeEmpty())
			})
		})
		When("a source body is interrupted during refresh", func() {
			BeforeEach(func() {
				mockDownloader = NewMockFileDownloader(GinkgoT())
				mockDownloader.On("DownloadFile", mock.Anything, mock.Anything).
					Return(io.NopCloser(strings.NewReader("old-head.example\nold-tail.example\n")), nil).Once()
				lists = map[string][]config.BytesSource{
					"ads": {
						{Type: config.BytesSourceTypeFile, From: filepath.Join(GinkgoT().TempDir(), "missing")},
						mockListSource(), config.TextBytesSource("healthy.example"),
					},
				}
			})

			It("keeps the active group and accepts a later complete smaller list", func() {
				groups := []string{"ads"}
				Expect(sut.Match("old-tail.example", groups)).To(HaveKey("ads"))
				body := io.MultiReader(strings.NewReader("new-prefix.example\n"), iotest.ErrReader(io.ErrUnexpectedEOF))
				mockDownloader.On("DownloadFile", mock.Anything, mock.Anything).Return(io.NopCloser(body), nil).Once()

				refreshErr := sut.Refresh(ctx)
				Expect(sut.Match("old-tail.example", groups)).To(HaveKey("ads"))
				Expect(sut.Match("new-prefix.example", groups)).To(BeEmpty())
				Expect(errors.Is(refreshErr, io.ErrUnexpectedEOF)).To(BeTrue())

				mockDownloader.On("DownloadFile", mock.Anything, mock.Anything).
					Return(io.NopCloser(strings.NewReader("replacement.example\n")), nil).Once()
				Expect(sut.Refresh(ctx)).To(Succeed())
				Expect(sut.Match("old-tail.example", groups)).To(BeEmpty())
				Expect(sut.Match("replacement.example", groups)).To(HaveKey("ads"))
			})

			It("keeps the active group when the refresh context is canceled mid-read", func() {
				refreshCtx, cancel := context.WithCancel(ctx)
				defer cancel()
				r, w := io.Pipe()
				mockDownloader.On("DownloadFile", mock.Anything, mock.Anything).Return(r, nil).Once()
				go func() {
					_, _ = io.WriteString(w, "new-prefix.example\n")
					cancel()
					_ = w.Close()
				}()
				err := sut.Refresh(refreshCtx)
				Expect(sut.Match("old-tail.example", []string{"ads"})).To(HaveKey("ads"))
				Expect(sut.Match("new-prefix.example", []string{"ads"})).To(BeEmpty())
				Expect(errors.Is(err, context.Canceled)).To(BeTrue())

				mockDownloader.On("DownloadFile", mock.Anything, mock.Anything).
					Return(io.NopCloser(strings.NewReader("replacement.example\n")), nil).Once()
				Expect(sut.Refresh(ctx)).To(Succeed())
				Expect(sut.Match("replacement.example", []string{"ads"})).To(HaveKey("ads"))
			})
		})
		When("List has invalid lines", func() {
			BeforeEach(func() {
				lists = map[string][]config.BytesSource{
					"gr1": {
						config.TextBytesSource(
							"inlinedomain1.com",
							"invaliddomain!",
							"inlinedomain2.com",
						),
					},
				}
			})

			It("should still other domains", func() {
				group := sut.Match("inlinedomain1.com", []string{"gr1"})
				Expect(group).Should(HaveKey("gr1"))

				group = sut.Match("inlinedomain2.com", []string{"gr1"})
				Expect(group).Should(HaveKey("gr1"))
			})
		})
		When("a temporary/transient err occurs on download", func() {
			BeforeEach(func() {
				// should produce a transient error on second and third attempt
				mockDownloader = NewMockFileDownloader(GinkgoT())
				// First call during initialization
				mockDownloader.On("DownloadFile", mock.Anything, mock.Anything).
					Return(io.NopCloser(strings.NewReader("blocked1.com\nblocked2.com\n")), nil).Once()
				// Second call during first refresh
				mockDownloader.On("DownloadFile", mock.Anything, mock.Anything).
					Return(nil, &TransientError{inner: errors.New("boom")}).Once()
				// Third call during second refresh
				mockDownloader.On("DownloadFile", mock.Anything, mock.Anything).
					Return(nil, &TransientError{inner: errors.New("boom")}).Once()

				lists = map[string][]config.BytesSource{
					"gr1": {mockListSource()},
				}
			})

			It("should not delete existing elements from group cache", func(ctx context.Context) {
				By("Lists loaded without timeout", func() {
					Eventually(func(g Gomega) {
						group := sut.Match("blocked1.com", []string{"gr1"})
						g.Expect(group).Should(HaveKey("gr1"))
					}, "1s").Should(Succeed())
				})

				Expect(sut.refresh(ctx)).Should(HaveOccurred())

				By("List couldn't be loaded due to timeout", func() {
					group := sut.Match("blocked1.com", []string{"gr1"})
					Expect(group).Should(HaveKey("gr1"))
				})

				_ = sut.Refresh(ctx)

				By("List couldn't be loaded due to timeout", func() {
					group := sut.Match("blocked1.com", []string{"gr1"})
					Expect(group).Should(HaveKey("gr1"))
				})
			})
		})
		When("non transient err occurs on download", func() {
			BeforeEach(func() {
				// should produce a non transient error on second attempt
				mockDownloader = NewMockFileDownloader(GinkgoT())
				// First call during initialization
				mockDownloader.On("DownloadFile", mock.Anything, mock.Anything).
					Return(io.NopCloser(strings.NewReader("blocked1.com")), nil).Once()
				// Second call during refresh
				mockDownloader.On("DownloadFile", mock.Anything, mock.Anything).
					Return(nil, errors.New("boom")).Once()

				lists = map[string][]config.BytesSource{
					"gr1": {mockListSource()},
				}
			})

			It("should keep existing elements from group cache", func(ctx context.Context) {
				By("Lists loaded without err", func() {
					group := sut.Match("blocked1.com", []string{"gr1"})
					Expect(group).Should(HaveKey("gr1"))
				})

				Expect(sut.refresh(ctx)).Should(HaveOccurred())

				By("Lists from first load is kept", func() {
					group := sut.Match("blocked1.com", []string{"gr1"})
					Expect(group).Should(HaveKey("gr1"))
				})
			})
		})
		When("Configuration has 3 external working urls", func() {
			BeforeEach(func() {
				lists = map[string][]config.BytesSource{
					"gr1": config.NewBytesSources(server1.URL, server2.URL),
					"gr2": config.NewBytesSources(server3.URL),
				}
			})

			It("should download the list and match against", func() {
				group := sut.Match("blocked1.com", []string{"gr1", "gr2"})
				Expect(group).Should(HaveKey("gr1"))

				group = sut.Match("blocked1a.com", []string{"gr1", "gr2"})
				Expect(group).Should(HaveKey("gr1"))

				group = sut.Match("blocked1a.com", []string{"gr2"})
				Expect(group).Should(HaveKey("gr2"))
			})
		})
		When("Configuration has some faulty urls", func() {
			BeforeEach(func() {
				lists = map[string][]config.BytesSource{
					"gr1": config.NewBytesSources(server1.URL, server2.URL, "doesnotexist"),
					"gr2": config.NewBytesSources(server3.URL, "someotherfile"),
				}
			})

			It("should download the list and match against", func() {
				group := sut.Match("blocked1.com", []string{"gr1", "gr2"})
				Expect(group).Should(HaveKey("gr1"))

				group = sut.Match("blocked1a.com", []string{"gr1", "gr2"})
				Expect(group).Should(SatisfyAll(HaveKey("gr1"), HaveKey("gr2")))

				group = sut.Match("blocked1a.com", []string{"gr2"})
				Expect(group).Should(HaveKey("gr2"))
			})
		})
		When("List will be updated", func() {
			resultCnt := 0

			BeforeEach(func() {
				lists = map[string][]config.BytesSource{
					"gr1": config.NewBytesSources(server1.URL),
				}

				_ = Bus().SubscribeOnce(BlockingCacheGroupChanged, func(listType ListCacheType, group string, cnt int) {
					resultCnt = cnt
				})
			})

			It("event should be fired and contain count of elements in downloaded lists", func() {
				group := sut.Match("blocked1.com", []string{})
				Expect(group).Should(BeEmpty())
				Expect(resultCnt).Should(Equal(3))
			})
		})
		When("multiple groups are passed", func() {
			BeforeEach(func() {
				lists = map[string][]config.BytesSource{
					"gr1": config.NewBytesSources(file1.Path, file2.Path),
					"gr2": config.NewBytesSources("file://" + file3.Path),
				}
			})

			It("should match", func() {
				Expect(sut.groupedCache.ElementCount("gr1")).Should(Equal(3))
				Expect(sut.groupedCache.ElementCount("gr2")).Should(Equal(2))

				group := sut.Match("blocked1.com", []string{"gr1", "gr2"})
				Expect(group).Should(HaveKey("gr1"))

				group = sut.Match("blocked1a.com", []string{"gr1", "gr2"})
				Expect(group).Should(HaveKey("gr1"))

				group = sut.Match("blocked1a.com", []string{"gr2"})
				Expect(group).Should(HaveKey("gr2"))
			})
		})
		When("group with bigger files", func() {
			var (
				file1, file2, file3    string
				lines1, lines2, lines3 int
			)
			BeforeEach(func() {
				file1, lines1 = createTestListFile(GinkgoT(), GinkgoT().TempDir(), 10000)
				file2, lines2 = createTestListFile(GinkgoT(), GinkgoT().TempDir(), 15000)
				file3, lines3 = createTestListFile(GinkgoT(), GinkgoT().TempDir(), 13000)
				lists = map[string][]config.BytesSource{
					"gr1": config.NewBytesSources(file1, file2, file3),
				}
			})
			It("should match", func() {
				sut, err = NewListCache(ctx, ListCacheTypeDenylist, sutConfig, lists, downloader)
				Expect(err).Should(Succeed())

				Expect(sut.groupedCache.ElementCount("gr1")).Should(Equal(lines1 + lines2 + lines3))
			})
		})
		When("inline list content is defined", func() {
			BeforeEach(func() {
				lists = map[string][]config.BytesSource{
					"gr1": {config.TextBytesSource(
						"inlinedomain1.com",
						"#some comment",
						"inlinedomain2.com",
					)},
				}
			})

			It("should match", func() {
				Expect(sut.groupedCache.ElementCount("gr1")).Should(Equal(2))
				group := sut.Match("inlinedomain1.com", []string{"gr1"})
				Expect(group).Should(HaveKey("gr1"))

				group = sut.Match("inlinedomain2.com", []string{"gr1"})
				Expect(group).Should(HaveKey("gr1"))
			})
		})
		When("Text file can't be parsed", func() {
			BeforeEach(func() {
				lists = map[string][]config.BytesSource{
					"gr1": {
						config.TextBytesSource(
							"inlinedomain1.com",
							"lineTooLong"+strings.Repeat("x", bufio.MaxScanTokenSize), // too long
						),
					},
				}
			})

			It("should still match already imported strings", func() {
				group := sut.Match("inlinedomain1.com", []string{"gr1"})
				Expect(group).Should(HaveKey("gr1"))
			})
		})
		When("Text file has too many errors", func() {
			BeforeEach(func() {
				sutConfig.MaxErrorsPerSource = 0
				sutConfig.Strategy = config.InitStrategyFailOnError
				lists = map[string][]config.BytesSource{
					"gr1": {
						config.TextBytesSource("invaliddomain!"), // too many errors since `maxErrorsPerSource` is 0
					},
				}
				expectFail = true
			})
			It("should fail parsing", func() {
				Expect(err).Should(MatchError(parsers.ErrTooManyErrors))
			})
		})
		When("file has end of line comment", func() {
			BeforeEach(func() {
				lists = map[string][]config.BytesSource{
					"gr1": {config.TextBytesSource("inlinedomain1.com#a comment")},
				}
			})

			It("should still parse the domain", func() {
				group := sut.Match("inlinedomain1.com", []string{"gr1"})
				Expect(group).Should(HaveKey("gr1"))
			})
		})
		When("inline regex content is defined", func() {
			BeforeEach(func() {
				lists = map[string][]config.BytesSource{
					"gr1": {config.TextBytesSource("/^apple\\.(de|com)$/")},
				}
			})

			It("should match", func() {
				group := sut.Match("apple.com", []string{"gr1"})
				Expect(group).Should(HaveKey("gr1"))

				group = sut.Match("apple.de", []string{"gr1"})
				Expect(group).Should(HaveKey("gr1"))
			})
		})
	})
	Describe("LogConfig", func() {
		var (
			logger *logrus.Entry
			hook   *log.MockLoggerHook
		)

		BeforeEach(func() {
			logger, hook = log.NewMockEntry()

			lists = map[string][]config.BytesSource{
				"gr1": config.NewBytesSources(server1.URL, server2.URL),
				"gr2": {config.TextBytesSource("inline", "definition")},
			}
		})

		It("should print list configuration", func() {
			sut, err = NewListCache(ctx, ListCacheTypeDenylist, sutConfig, lists, downloader)
			Expect(err).Should(Succeed())

			sut.LogConfig(logger)
			Expect(hook.Calls).ShouldNot(BeEmpty())
			Expect(hook.Messages).Should(ContainElements(
				ContainSubstring("gr1:"),
				ContainSubstring("gr2:"),
				ContainSubstring("TOTAL:"),
			))
		})
	})

	Describe("loading strategy", func() {
		When("async load is enabled", func() {
			BeforeEach(func() {
				sutConfig.Strategy = config.InitStrategyFast

				lists = map[string][]config.BytesSource{
					"gr1": config.NewBytesSources("doesnotexist"),
				}
			})

			It("should never return an error", func() {
				_, err := NewListCache(ctx, ListCacheTypeDenylist, sutConfig, lists, downloader)
				Expect(err).Should(Succeed())
			})
		})
	})

	Describe("multiple sources with transient error (issue #1825)", func() {
		When("one source succeeds and another has a transient error", func() {
			BeforeEach(func() {
				// First source succeeds, second source has transient error (timeout)
				mockDownloader = NewMockFileDownloader(GinkgoT())
				// First source loads successfully
				mockDownloader.On("DownloadFile", mock.Anything, mock.Anything).
					Return(io.NopCloser(strings.NewReader("blocked1.com\nblocked2.com\n")), nil).Once()
				// Second source has transient error
				mockDownloader.On("DownloadFile", mock.Anything, mock.Anything).
					Return(nil, &TransientError{inner: errors.New("Client.Timeout exceeded while awaiting headers")}).Once()

				sutConfig.Strategy = config.InitStrategyFailOnError

				lists = map[string][]config.BytesSource{
					"gr1": {
						mockListSource(), // First call succeeds with entries
						mockListSource(), // Second call has transient error
					},
				}
			})

			It("should succeed with entries from the successful source", func() {
				// This test reproduces the bug reported in issue #1825
				// Currently this FAILS because transient errors cause the entire group to fail
				// even when other sources loaded successfully
				Expect(err).Should(Succeed(), "initialization should succeed when at least one source loads")
				Expect(sut).ShouldNot(BeNil())

				// Verify the successful source's entries are available
				group := sut.Match("blocked1.com", []string{"gr1"})
				Expect(group).Should(HaveKey("gr1"), "entries from successful source should be available")

				group = sut.Match("blocked2.com", []string{"gr1"})
				Expect(group).Should(HaveKey("gr1"), "entries from successful source should be available")
			})
		})

		When("one source succeeds and another has a transient error with blocking strategy", func() {
			BeforeEach(func() {
				mockDownloader = NewMockFileDownloader(GinkgoT())
				// First source loads successfully
				mockDownloader.On("DownloadFile", mock.Anything, mock.Anything).
					Return(io.NopCloser(strings.NewReader("blocked1.com\nblocked2.com\n")), nil).Once()
				// Second source has transient error
				mockDownloader.On("DownloadFile", mock.Anything, mock.Anything).
					Return(nil, &TransientError{inner: errors.New("Client.Timeout exceeded while awaiting headers")}).Once()

				sutConfig.Strategy = config.InitStrategyBlocking

				lists = map[string][]config.BytesSource{
					"gr1": {
						mockListSource(),
						mockListSource(),
					},
				}
			})

			It("should succeed with entries from the successful source", func() {
				Expect(err).Should(Succeed(), "initialization should succeed when at least one source loads")
				Expect(sut).ShouldNot(BeNil())

				group := sut.Match("blocked1.com", []string{"gr1"})
				Expect(group).Should(HaveKey("gr1"))
			})
		})
	})
})

var _ = Describe("ListCache.seedFromDisk", func() {
	It("retains the disk seed when the first network refresh is interrupted", func(ctx context.Context) {
		dir := GinkgoT().TempDir()
		url := "http://example.com/list.txt"
		Expect(os.WriteFile(cacheFilePath(dir, url), []byte("seeded.com\n"), 0o600)).Should(Succeed())

		grouped := stringcache.NewChainedGroupedCache(
			stringcache.NewInMemoryGroupedRegexCache(),
			stringcache.NewInMemoryGroupedWildcardCache(),
			stringcache.NewInMemoryGroupedStringCache(),
		)

		sut := &ListCache{
			groupedCache: grouped,
			refreshSem:   make(chan struct{}, 1),
			cfg: config.SourceLoading{
				Downloads: config.Downloader{CachePath: dir},
			},
			groupSources: map[string][]config.BytesSource{
				"ads": {{Type: config.BytesSourceTypeHttp, From: url}},
			},
		}

		sut.seedFromDisk(ctx)

		Expect(sut.Match("seeded.com", []string{"ads"})).Should(HaveKey("ads"))
		download := NewMockFileDownloader(GinkgoT())
		body := io.MultiReader(strings.NewReader("partial.com\n"), iotest.ErrReader(io.ErrUnexpectedEOF))
		download.On("DownloadFile", mock.Anything, url).Return(io.NopCloser(body), nil).Once()
		sut.downloader = download
		Expect(sut.Refresh(ctx)).To(HaveOccurred())
		Expect(sut.Match("seeded.com", []string{"ads"})).To(HaveKey("ads"))
		Expect(sut.Match("partial.com", []string{"ads"})).To(BeEmpty())
	})

	It("also seeds inline and file sources that share a group with an HTTP source", func(ctx context.Context) {
		dir := GinkgoT().TempDir()
		url := "http://example.com/list.txt"
		Expect(os.WriteFile(cacheFilePath(dir, url), []byte("http-seeded.com\n"), 0o600)).Should(Succeed())

		listFile := filepath.Join(GinkgoT().TempDir(), "local.txt")
		Expect(os.WriteFile(listFile, []byte("file-seeded.com\n"), 0o600)).Should(Succeed())

		grouped := stringcache.NewChainedGroupedCache(
			stringcache.NewInMemoryGroupedRegexCache(),
			stringcache.NewInMemoryGroupedWildcardCache(),
			stringcache.NewInMemoryGroupedStringCache(),
		)

		sut := &ListCache{
			groupedCache: grouped,
			cfg: config.SourceLoading{
				Downloads: config.Downloader{CachePath: dir},
			},
			groupSources: map[string][]config.BytesSource{
				"ads": {
					{Type: config.BytesSourceTypeHttp, From: url},
					{Type: config.BytesSourceTypeFile, From: listFile},
					{Type: config.BytesSourceTypeText, From: "inline-seeded.com"},
				},
			},
		}

		sut.seedFromDisk(ctx)

		Expect(sut.Match("http-seeded.com", []string{"ads"})).Should(HaveKey("ads"))
		Expect(sut.Match("file-seeded.com", []string{"ads"})).Should(HaveKey("ads"))
		Expect(sut.Match("inline-seeded.com", []string{"ads"})).Should(HaveKey("ads"))
	})
})

// mockListSource returns a BytesSource that will use the mockDownloader
func mockListSource() config.BytesSource {
	return config.BytesSource{
		Type: config.BytesSourceTypeHttp,
		From: "http://mock-downloader",
	}
}

// testFailer is satisfied by both *testing.B and GinkgoT().
type testFailer interface {
	Helper()
	Fatal(args ...any)
}

func createTestListFile(tb testFailer, dir string, totalLines int) (string, int) {
	tb.Helper()

	file, err := os.CreateTemp(dir, "blocky")
	if err != nil {
		tb.Fatal(err)
	}

	w := bufio.NewWriter(file)
	for range totalLines {
		fmt.Fprintln(w, uuid.NewString()+".com")
	}

	// close the file even if flushing fails, and report both errors
	flushErr := w.Flush()
	closeErr := file.Close()
	if err := errors.Join(flushErr, closeErr); err != nil {
		tb.Fatal(err)
	}

	return file.Name(), totalLines
}
