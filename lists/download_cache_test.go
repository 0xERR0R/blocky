package lists

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing/iotest"
	"time"

	"github.com/0xERR0R/blocky/config"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Download cache helpers", func() {
	Describe("cacheFilePath", func() {
		It("is deterministic and hex-encoded per URL", func() {
			p1 := cacheFilePath("/cache", "http://example.com/list.txt")
			p2 := cacheFilePath("/cache", "http://example.com/list.txt")
			p3 := cacheFilePath("/cache", "http://example.com/other.txt")

			Expect(p1).Should(Equal(p2))
			Expect(p1).ShouldNot(Equal(p3))
			Expect(filepath.Dir(p1)).Should(Equal("/cache"))
			Expect(filepath.Base(p1)).Should(HaveLen(64)) // sha256 hex
		})
	})

	Describe("openCached", func() {
		It("returns a reader with the cached content (hit)", func() {
			dir := GinkgoT().TempDir()
			url := "http://example.com/list.txt"
			content := []byte("cached body")

			Expect(os.WriteFile(cacheFilePath(dir, url), content, 0o600)).Should(Succeed())

			rc, err := openCached(dir, url)
			Expect(err).Should(Succeed())

			defer rc.Close()

			got, err := io.ReadAll(rc)
			Expect(err).Should(Succeed())
			Expect(got).Should(Equal(content))
		})

		It("returns an os.ErrNotExist error when the cache file is absent (miss)", func() {
			dir := GinkgoT().TempDir()

			_, err := openCached(dir, "http://absent")
			Expect(err).Should(HaveOccurred())
			Expect(errors.Is(err, os.ErrNotExist)).Should(BeTrue())
		})
	})
})

var _ = Describe("NewDownloader cache selection", func() {
	var dlCfg config.Downloader

	BeforeEach(func() {
		var err error
		dlCfg, err = config.WithDefaults[config.Downloader]()
		Expect(err).Should(Succeed())
	})

	It("returns a plain downloader when cachePath is empty", func() {
		_, ok := NewDownloader(dlCfg, nil).(*httpDownloader)
		Expect(ok).Should(BeTrue())
	})

	It("returns a caching downloader and creates the dir when cachePath is set", func() {
		dir := filepath.Join(GinkgoT().TempDir(), "sub", "cache")
		dlCfg.CachePath = dir

		_, ok := NewDownloader(dlCfg, nil).(*cachingDownloader)
		Expect(ok).Should(BeTrue())
		Expect(dir).Should(BeADirectory())
	})

	It("degrades to a plain downloader when the dir cannot be created", func() {
		blocker := filepath.Join(GinkgoT().TempDir(), "blocker")
		Expect(os.WriteFile(blocker, []byte("x"), 0o600)).Should(Succeed())
		dlCfg.CachePath = filepath.Join(blocker, "cache") // parent is a regular file, so MkdirAll fails on all platforms

		_, ok := NewDownloader(dlCfg, nil).(*httpDownloader)
		Expect(ok).Should(BeTrue())
	})
})

var _ = Describe("cachingDownloader", func() {
	var (
		dir   string
		sut   *cachingDownloader
		dlCfg config.Downloader
	)

	BeforeEach(func() {
		var err error
		dlCfg, err = config.WithDefaults[config.Downloader]()
		Expect(err).Should(Succeed())
		dlCfg.Attempts = 1
		dlCfg.Cooldown = config.Duration(time.Millisecond)

		dir = GinkgoT().TempDir()
		sut = newCachingDownloader(newDownloader(dlCfg, nil), dir)
	})

	readAll := func(r io.ReadCloser) string {
		defer r.Close()
		buf := new(strings.Builder)
		_, err := io.Copy(buf, r)
		Expect(err).Should(Succeed())

		return buf.String()
	}

	When("a 200 response is downloaded", func() {
		It("returns the body and writes it to disk", func(ctx context.Context) {
			server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				_, _ = rw.Write([]byte("a.com\nb.com"))
			}))
			DeferCleanup(server.Close)

			reader, err := sut.DownloadFile(ctx, server.URL)
			Expect(err).Should(Succeed())
			Expect(readAll(reader)).Should(Equal("a.com\nb.com")) // draining to EOF finalizes the cache file

			onDisk, err := os.ReadFile(cacheFilePath(dir, server.URL))
			Expect(err).Should(Succeed())
			Expect(string(onDisk)).Should(Equal("a.com\nb.com"))

			entries, err := os.ReadDir(dir)
			Expect(err).Should(Succeed())
			Expect(entries).Should(HaveLen(1)) // no leftover temp file
		})
	})

	It("preserves the cached file and validators after a body read error", func() {
		const url = "http://example.com/list.txt"
		path := cacheFilePath(dir, url)
		Expect(os.WriteFile(path, []byte("old.example\n"), 0o600)).Should(Succeed())
		sut.setValidators(url, `"old"`, "")

		// TimeoutReader returns the prefix, then a one-time error, then EOF.
		header := make(http.Header)
		header.Set("ETag", `"new"`)
		r, err := sut.serveAndStore(url, &downloadResponse{
			header: header,
			body:   io.NopCloser(iotest.TimeoutReader(strings.NewReader("prefix.example\n"))),
		})
		Expect(err).Should(Succeed())
		prefix, err := io.ReadAll(r)
		Expect(err).Should(MatchError(iotest.ErrTimeout))
		Expect(string(prefix)).Should(Equal("prefix.example\n"))
		Expect(r.Close()).Should(Succeed())

		Expect(os.ReadFile(path)).Should(Equal([]byte("old.example\n")))
		Expect(sut.conditionalHeader(url).Get("If-None-Match")).Should(Equal(`"old"`))
		Expect(os.ReadDir(dir)).Should(HaveLen(1))
	})

	When("the reader is closed before EOF", func() {
		It("drains the rest of the body into the cache file and leaves no temp file", func(ctx context.Context) {
			server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				_, _ = rw.Write([]byte("a.com\nb.com\nc.com"))
			}))
			DeferCleanup(server.Close)

			reader, err := sut.DownloadFile(ctx, server.URL)
			Expect(err).Should(Succeed())

			buf := make([]byte, 3)
			_, _ = reader.Read(buf) // read a little, but not to EOF
			Expect(reader.Close()).Should(Succeed())

			// Close drains the unread remainder so the cache still holds the full body.
			onDisk, err := os.ReadFile(cacheFilePath(dir, server.URL))
			Expect(err).Should(Succeed())
			Expect(string(onDisk)).Should(Equal("a.com\nb.com\nc.com"))

			entries, err := os.ReadDir(dir)
			Expect(err).Should(Succeed())
			Expect(entries).Should(HaveLen(1)) // cache file only, no leftover temp
		})
	})

	When("the source answers with a permanent HTTP error after a copy was cached", func() {
		It("surfaces the error instead of serving the stale cached copy", func(ctx context.Context) {
			var fail bool
			server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				if fail {
					http.Error(rw, "gone", http.StatusNotFound)

					return
				}

				_, _ = rw.Write([]byte("a.com\nb.com"))
			}))
			DeferCleanup(server.Close)

			reader, err := sut.DownloadFile(ctx, server.URL)
			Expect(err).Should(Succeed())
			Expect(readAll(reader)).Should(Equal("a.com\nb.com")) // cached on disk

			fail = true // source now reachable but returns 404

			_, err = sut.DownloadFile(ctx, server.URL)
			Expect(err).Should(MatchError(ContainSubstring("status code 404")))
			Expect(cacheFilePath(dir, server.URL)).Should(BeAnExistingFile()) // stale copy kept, just not served
		})
	})

	When("a 304 is received but the cache file is missing", func() {
		It("forces a full download and re-creates the cache file", func(ctx context.Context) {
			var bodyBytes int

			server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				if req.Header.Get("If-None-Match") == `"v1"` {
					rw.WriteHeader(http.StatusNotModified)

					return
				}

				rw.Header().Set("ETag", `"v1"`)
				n, _ := rw.Write([]byte("a.com\nb.com"))
				bodyBytes += n
			}))
			DeferCleanup(server.Close)

			// First download stores the body + ETag.
			reader, err := sut.DownloadFile(ctx, server.URL)
			Expect(err).Should(Succeed())
			Expect(readAll(reader)).Should(Equal("a.com\nb.com"))
			bytesAfterFirst := bodyBytes

			// Remove the cache file so the next 304 must fall back to a full GET.
			Expect(os.Remove(cacheFilePath(dir, server.URL))).Should(Succeed())

			reader, err = sut.DownloadFile(ctx, server.URL)
			Expect(err).Should(Succeed())
			Expect(readAll(reader)).Should(Equal("a.com\nb.com"))

			Expect(bodyBytes).Should(BeNumerically(">", bytesAfterFirst)) // body re-downloaded
			Expect(cacheFilePath(dir, server.URL)).Should(BeAnExistingFile())
		})
	})

	When("a download fails after a copy was cached", func() {
		It("serves the stale cached copy instead of failing", func(ctx context.Context) {
			server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				_, _ = rw.Write([]byte("a.com\nb.com"))
			}))
			DeferCleanup(server.Close)

			reader, err := sut.DownloadFile(ctx, server.URL)
			Expect(err).Should(Succeed())
			Expect(readAll(reader)).Should(Equal("a.com\nb.com"))

			server.Close() // source is now unreachable

			reader, err = sut.DownloadFile(ctx, server.URL)
			Expect(err).Should(Succeed())
			Expect(readAll(reader)).Should(Equal("a.com\nb.com")) // from disk
		})
	})

	When("a download fails and nothing was cached", func() {
		It("returns the error", func(ctx context.Context) {
			_, err := sut.DownloadFile(ctx, "http://127.0.0.1:1/never")
			Expect(err).Should(MatchError(ContainSubstring("failed to download")))
		})
	})

	When("a previously downloaded source is unchanged", func() {
		It("sends conditional headers and serves the 304 from disk without a body transfer", func(ctx context.Context) {
			var (
				requests  int
				bodyBytes int
			)

			server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				requests++
				if req.Header.Get("If-None-Match") == `"v1"` {
					rw.WriteHeader(http.StatusNotModified)

					return
				}

				rw.Header().Set("ETag", `"v1"`)
				n, _ := rw.Write([]byte("a.com\nb.com"))
				bodyBytes += n
			}))
			DeferCleanup(server.Close)

			// First download: 200, stores body + ETag.
			reader, err := sut.DownloadFile(ctx, server.URL)
			Expect(err).Should(Succeed())
			Expect(readAll(reader)).Should(Equal("a.com\nb.com"))

			bytesAfterFirst := bodyBytes

			// Second download: conditional, 304, served from disk.
			reader, err = sut.DownloadFile(ctx, server.URL)
			Expect(err).Should(Succeed())
			Expect(readAll(reader)).Should(Equal("a.com\nb.com"))

			Expect(requests).Should(Equal(2))
			Expect(bodyBytes).Should(Equal(bytesAfterFirst)) // no second body transfer
		})
	})
})

var _ = Describe("tolerantFileWriter", func() {
	It("swallows write errors, flags failure, and skips further writes", func() {
		fw := &failingWriter{}
		tw := &tolerantFileWriter{w: fw}

		n, err := tw.Write([]byte("hello"))
		Expect(err).Should(Succeed()) // never propagates the underlying error
		Expect(n).Should(Equal(5))
		Expect(tw.failed).Should(BeTrue())
		Expect(fw.calls).Should(Equal(1))

		n, err = tw.Write([]byte("world"))
		Expect(err).Should(Succeed())
		Expect(n).Should(Equal(5))
		Expect(fw.calls).Should(Equal(1)) // underlying not called again after failure
	})

	It("passes writes through to the underlying writer on the happy path", func() {
		var buf bytes.Buffer
		tw := &tolerantFileWriter{w: &buf}

		n, err := tw.Write([]byte("abc"))
		Expect(err).Should(Succeed())
		Expect(n).Should(Equal(3))
		Expect(tw.failed).Should(BeFalse())
		Expect(buf.String()).Should(Equal("abc"))
	})
})

type failingWriter struct{ calls int }

func (w *failingWriter) Write(p []byte) (int, error) {
	w.calls++

	return 0, errors.New("simulated disk-full write error")
}
