package resolver

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"

	"github.com/0xERR0R/blocky/config"
	"github.com/0xERR0R/blocky/lists"
	"github.com/0xERR0R/blocky/lists/parsers"
	"github.com/0xERR0R/blocky/model"
	"github.com/0xERR0R/blocky/util"
	"github.com/ThinkChaos/parcour"
	"github.com/ThinkChaos/parcour/jobgroup"
	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

const (
	// reduce initial capacity so we don't waste memory if there are less entries than before
	memReleaseFactor = 2

	producersBuffCap = 1000
)

type HostsFileEntry = parsers.HostsFileEntry

type HostsFileResolver struct {
	configurable[*config.HostsFile]
	NextResolver
	typed

	// hosts is replaced as a whole on each reload, while queries read it
	hosts      atomic.Pointer[splitHostsFileData]
	downloader lists.FileDownloader
}

func NewHostsFileResolver(ctx context.Context,
	cfg config.HostsFile,
	bootstrap *Bootstrap,
) (*HostsFileResolver, error) {
	r := HostsFileResolver{
		configurable: withConfig(&cfg),
		typed:        withType("hosts_file"),

		downloader: lists.NewDownloader(cfg.Loading.Downloads, bootstrap.NewHTTPTransport()),
	}

	r.hosts.Store(&splitHostsFileData{})

	err := cfg.Loading.StartPeriodicRefresh(ctx, r.loadSources, func(err error) {
		_, logger := r.log(ctx)
		logger.WithError(err).Errorf("could not load hosts files")
	})
	if err != nil {
		return nil, fmt.Errorf("failed to start periodic refresh for hosts files: %w", err)
	}

	return &r, nil
}

// LogConfig implements `config.Configurable`.
func (r *HostsFileResolver) LogConfig(logger *logrus.Entry) {
	r.cfg.LogConfig(logger)

	logger.Infof("cache entries = %d", r.hosts.Load().len())
}

// handleReverseDNS answers a PTR query for the reverse name of an address in the hosts
// files. A query for another type at such a name is marked as one for an existing name
// by Resolve, which finds the reverse name in arpaNames.
func (r *HostsFileResolver) handleReverseDNS(hosts splitHostsFileData, request *model.Request) *model.Response {
	question := request.Req.Question[0]
	if question.Qtype != dns.TypePTR {
		return nil
	}

	questionIP, err := util.ParseIPFromArpaAddr(question.Name)
	if err != nil {
		// ignore the parse error, and pass the request down the chain
		return nil
	}

	hostNames := r.lookupHostNames(hosts, questionIP)
	if len(hostNames) == 0 {
		return nil
	}

	hdr := util.CreateHeader(question, r.cfg.HostsTTL.SecondsU32())
	answers := make([]dns.RR, 0, len(hostNames))

	for _, name := range hostNames {
		ptr := new(dns.PTR)
		ptr.Ptr = dns.Fqdn(name)
		ptr.Hdr = hdr
		answers = append(answers, ptr)
	}

	return model.NewResponseWithAnswers(request, answers, model.ResponseTypeHOSTSFILE, "HOSTS FILE")
}

// lookupHostNames returns the host name and its aliases mapped to the given IP by the
// loaded hosts files, or nil if there is no match. Loopback addresses are skipped when
// FilterLoopback is enabled. Only in-memory data is consulted (no network I/O).
func (r *HostsFileResolver) lookupHostNames(hosts splitHostsFileData, ip net.IP) []string {
	if r.cfg.FilterLoopback && ip.IsLoopback() {
		// skip the search: we won't find anything
		return nil
	}

	// search only in the hosts with an IP version that matches the question
	hostsData := hosts.v4
	if ip.To4() == nil {
		hostsData = hosts.v6
	}

	for host, hostData := range hostsData.hosts {
		if hostData.IP.Equal(ip) {
			names := make([]string, 0, len(hostData.Aliases)+1)
			names = append(names, host)
			names = append(names, hostData.Aliases...)

			return names
		}
	}

	return nil
}

// LookupReverse returns the host names mapped to the given IP by the loaded hosts
// files, consulting only in-memory data (no network I/O). Returns nil if there is no match.
func (r *HostsFileResolver) LookupReverse(ip net.IP) []string {
	return r.lookupHostNames(*r.hosts.Load(), ip)
}

func (r *HostsFileResolver) Resolve(ctx context.Context, request *model.Request) (*model.Response, error) {
	if !r.IsEnabled() {
		return r.next.Resolve(ctx, request)
	}

	ctx, logger := r.log(ctx)

	// Load the hosts once, so that the answer and the check whether the name
	// exists come from the same data, even if a reload replaces it meanwhile.
	hosts := *r.hosts.Load()

	reverseResp := r.handleReverseDNS(hosts, request)
	if reverseResp != nil {
		return reverseResp, nil
	}

	question := request.Req.Question[0]
	domain := util.ExtractDomain(question)

	response := r.resolve(hosts, question, domain)
	if response != nil {
		logger.WithFields(logrus.Fields{
			logFieldAnswer: util.Obfuscate(util.AnswerToString(response)),
			logFieldDomain: util.Obfuscate(domain),
		}).Debugf("returning hosts file entry")

		return model.NewResponseWithAnswers(request, response, model.ResponseTypeHOSTSFILE, "HOSTS FILE"), nil
	}

	// the name exists, so the next resolver must not deny it
	if hosts.hasName(domain) {
		request.HasLocalRecords = true
	}

	if isTraceEnabled(logger) {
		logger.WithField("next_resolver", Name(r.next)).Trace("go to next resolver")
	}

	return r.next.Resolve(ctx, request)
}

func (r *HostsFileResolver) resolve(hosts splitHostsFileData, question dns.Question, domain string) []dns.RR {
	ip := hosts.getIP(dns.Type(question.Qtype), domain)
	if ip == nil {
		return nil
	}

	rr, _ := util.CreateAnswerFromQuestion(question, ip, r.cfg.HostsTTL.SecondsU32())

	return []dns.RR{rr}
}

func (r *HostsFileResolver) loadSources(ctx context.Context) error {
	if !r.IsEnabled() {
		return nil
	}

	ctx, logger := r.log(ctx)

	logger.Debug("loading hosts files")

	//nolint:ineffassign,staticcheck,wastedassign // keep `ctx :=` so if we use ctx in the future, we use the correct one
	consumersGrp, ctx := jobgroup.WithContext(ctx)
	defer consumersGrp.Close()

	producersGrp := jobgroup.WithMaxConcurrency(consumersGrp, r.cfg.Loading.Concurrency)
	defer producersGrp.Close()

	producers := parcour.NewProducersWithBuffer[*HostsFileEntry](producersGrp, consumersGrp, producersBuffCap)
	defer producers.Close()

	for i, source := range r.cfg.Sources {
		producers.GoProduce(func(ctx context.Context, hostsChan chan<- *HostsFileEntry) error {
			locInfo := fmt.Sprintf("item #%d", i)

			opener, err := lists.NewSourceOpener(locInfo, source, r.downloader)
			if err != nil {
				return fmt.Errorf("failed to create source opener for %s: %w", locInfo, err)
			}

			err = r.parseFile(ctx, opener, hostsChan)
			if err != nil {
				return fmt.Errorf("error parsing %s: %w", opener, err) // err is parsers.ErrTooManyErrors
			}

			return nil
		})
	}

	newHosts := newSplitHostsDataWithSameCapacity(*r.hosts.Load())

	producers.GoConsume(func(ctx context.Context, ch <-chan *HostsFileEntry) error {
		for entry := range ch {
			newHosts.add(entry)
		}

		return nil
	})

	err := producers.Wait()
	if err != nil {
		return fmt.Errorf("failed to load hosts file sources: %w", err)
	}

	newHosts.indexArpaNames()

	r.hosts.Store(&newHosts)

	return nil
}

func (r *HostsFileResolver) parseFile(
	ctx context.Context, opener lists.SourceOpener, hostsChan chan<- *HostsFileEntry,
) error {
	reader, err := opener.Open(ctx)
	if err != nil {
		return fmt.Errorf("failed to open hosts file source %s: %w", opener, err)
	}
	defer reader.Close()

	p := parsers.AllowErrors(parsers.HostsFile(reader), r.cfg.Loading.MaxErrorsPerSource)
	p.OnErr(func(err error) {
		_, logger := r.log(ctx)

		logger.Warnf("error parsing %s: %s, trying to continue", opener, err)
	})

	return parsers.ForEach[*HostsFileEntry](ctx, p, func(entry *HostsFileEntry) error {
		if len(entry.Interface) != 0 {
			// Ignore entries with a specific interface: we don't restrict what clients/interfaces we serve entries to,
			// so this avoids returning entries that can't be accessed by the client.
			return nil
		}

		// Ignore loopback, if so configured
		if r.cfg.FilterLoopback && (entry.IP.IsLoopback() || strings.EqualFold(entry.Name, localhostName)) {
			return nil
		}

		hostsChan <- entry

		return nil
	})
}

// stores hosts file data for IP versions separately
//
// Makes finding an IP for a question faster.
// Especially reverse lookups where we have to iterate through
// all the known hosts.
type splitHostsFileData struct {
	v4 hostsFileData
	v6 hostsFileData

	// arpaNames holds the other names in `arpa` that exist through the hosts
	// files: the reverse names of their addresses in the special-use reverse
	// zones, and the ancestors of those and of their names in `arpa` (see
	// indexArpaNames).
	arpaNames map[string]struct{}
}

func newSplitHostsDataWithSameCapacity(other splitHostsFileData) splitHostsFileData {
	return splitHostsFileData{
		v4: newHostsDataWithSameCapacity(other.v4),
		v6: newHostsDataWithSameCapacity(other.v6),
	}
}

func (d splitHostsFileData) isEmpty() bool {
	return d.len() == 0
}

func (d splitHostsFileData) len() int {
	return d.v4.len() + d.v6.len()
}

func (d splitHostsFileData) getIP(qType dns.Type, domain string) net.IP {
	switch uint16(qType) {
	case dns.TypeA:
		return d.v4.getIP(domain)
	case dns.TypeAAAA:
		return d.v6.getIP(domain)
	}

	return nil
}

// hasName reports whether domain exists through the hosts files: it has an address of
// either IP version, or it is one of arpaNames.
func (d splitHostsFileData) hasName(domain string) bool {
	if _, ok := d.arpaNames[domain]; ok {
		return true
	}

	return d.v4.getIP(domain) != nil || d.v6.getIP(domain) != nil
}

// indexArpaNames fills arpaNames from the loaded hosts and aliases. The aliases are
// indexed on their own: a later entry for the same name replaces the host, but not the
// aliases of the earlier one.
func (d *splitHostsFileData) indexArpaNames() {
	d.arpaNames = make(map[string]struct{})
	seenIPs := make(map[string]struct{})

	addName := func(name string, ip net.IP) {
		addArpaAncestors(d.arpaNames, name)

		key := string(ip)
		if _, ok := seenIPs[key]; ok {
			return
		}

		seenIPs[key] = struct{}{}

		reverse, err := dns.ReverseAddr(ip.String())
		if err != nil || !isSUDNReverseName(reverse) {
			return
		}

		reverse = strings.TrimSuffix(reverse, ".")
		d.arpaNames[reverse] = struct{}{}
		addArpaAncestors(d.arpaNames, reverse)
	}

	for _, data := range []hostsFileData{d.v4, d.v6} {
		for name, host := range data.hosts {
			addName(name, host.IP)
		}

		for alias, ip := range data.aliases {
			addName(alias, ip)
		}
	}
}

func (d splitHostsFileData) add(entry *parsers.HostsFileEntry) {
	if entry.IP.To4() != nil {
		d.v4.add(entry)
	} else {
		d.v6.add(entry)
	}
}

type hostsFileData struct {
	hosts   map[string]hostData
	aliases map[string]net.IP
}

type hostData struct {
	IP      net.IP
	Aliases []string
}

func newHostsDataWithSameCapacity(other hostsFileData) hostsFileData {
	return hostsFileData{
		hosts:   make(map[string]hostData, len(other.hosts)/memReleaseFactor),
		aliases: make(map[string]net.IP, len(other.aliases)/memReleaseFactor),
	}
}

func (d hostsFileData) len() int {
	return len(d.hosts) + len(d.aliases)
}

func (d hostsFileData) getIP(hostname string) net.IP {
	if hostData, ok := d.hosts[hostname]; ok {
		return hostData.IP
	}

	if ip, ok := d.aliases[hostname]; ok {
		return ip
	}

	return nil
}

func (d hostsFileData) add(entry *parsers.HostsFileEntry) {
	// queries are looked up by their lower case name
	name := strings.ToLower(entry.Name)
	aliases := make([]string, len(entry.Aliases))

	for i, alias := range entry.Aliases {
		aliases[i] = strings.ToLower(alias)
		d.aliases[aliases[i]] = entry.IP
	}

	d.hosts[name] = hostData{entry.IP, aliases}
}
