package e2e

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/jedisct1/go-dnsstamps"
	"github.com/miekg/dns"
	dockernetwork "github.com/moby/moby/api/types/network"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/testcontainers/testcontainers-go"
	testNet "github.com/testcontainers/testcontainers-go/network"
)

// getRandomNetwork returns a new test network which is used for the tests and removed afterwards.
func getRandomNetwork(ctx context.Context) *testcontainers.DockerNetwork {
	e2eNet, err := testNet.New(ctx)
	Expect(err).Should(Succeed())
	DeferCleanup(func(ctx context.Context) {
		Expect(e2eNet.Remove(ctx)).Should(Succeed())
	})

	return e2eNet
}

// getIPv6Network returns a new dual-stack test network with IPv6 enabled.
// Note: uses fixed subnets, so only one instance can exist per Docker host at a time.
// If IPv6 is unavailable on the Docker host, the current test is skipped.
func getIPv6Network(ctx context.Context) *testcontainers.DockerNetwork {
	e2eNet, err := testNet.New(ctx,
		testNet.WithEnableIPv6(),
		testNet.WithIPAM(&dockernetwork.IPAM{
			Config: []dockernetwork.IPAMConfig{
				{Subnet: netip.MustParsePrefix("172.28.0.0/16")},
				{Subnet: netip.MustParsePrefix("fd00:dead:beef::/48")},
			},
		}),
	)
	if err != nil {
		Skip("IPv6 network creation failed, skipping test (IPv6 may be unavailable on this Docker host): " + err.Error())
	}

	DeferCleanup(func(ctx context.Context) {
		Expect(e2eNet.Remove(ctx)).Should(Succeed())
	})

	return e2eNet
}

// deferTerminate is a helper function to terminate the container when the test is finished.
func deferTerminate[T testcontainers.Container](container T, err error) (T, error) {
	DeferCleanup(func(ctx context.Context) error {
		if container.IsRunning() {
			return container.Terminate(ctx)
		}

		return nil
	})

	return container, err
}

// startContainerWithNetwork starts the container with the given alias and attaches it to the test network.
// The container is wrapped with deferTerminate to terminate the container when the test is finished.
func startContainerWithNetwork(ctx context.Context, req testcontainers.ContainerRequest, alias string,
	e2eNet *testcontainers.DockerNetwork,
) (testcontainers.Container, error) {
	greq := testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	}
	Expect(withNetwork(alias, e2eNet).Customize(&greq)).Should(Succeed())

	return deferTerminate(testcontainers.GenericContainer(ctx, greq))
}

// doDNSRequest sends the given DNS message over TCP.
func doDNSRequest(ctx context.Context, container testcontainers.Container, message *dns.Msg) (*dns.Msg, error) {
	return doDNSRequestWithTransport(ctx, container, message, "tcp")
}

func doDNSRequestWithTransport(ctx context.Context, container testcontainers.Container, message *dns.Msg,
	transport string,
) (*dns.Msg, error) {
	const timeout = 5 * time.Second

	c := &dns.Client{
		Net:     transport,
		Timeout: timeout,
	}

	host, port, err := getContainerHostPort(ctx, container, "53/"+transport)
	if err != nil {
		return nil, err
	}

	msg, _, err := c.Exchange(message, net.JoinHostPort(host, port))

	return msg, err
}

// dialDNSPort connects to the DNS port of the container over TCP and closes the connection.
func dialDNSPort(ctx context.Context, container testcontainers.Container) error {
	const timeout = 5 * time.Second

	host, port, err := getContainerHostPort(ctx, container, "53/tcp")
	if err != nil {
		return err
	}

	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return err
	}

	return conn.Close()
}

// getContainerHostPort returns the host and port of the given container and port.
func getContainerHostPort(ctx context.Context, c testcontainers.Container, p string) (host, port string, err error) {
	res, err := c.MappedPort(ctx, p)
	if err != nil {
		return "", "", err
	}

	host, err = c.Host(ctx)
	if err != nil {
		return "", "", err
	}

	return host, res.Port(), err
}

// expectOnlyStartupLog checks a running container without allowing unexpected output.
func expectOnlyStartupLog(ctx context.Context, c testcontainers.Container) {
	GinkgoHelper()

	// TCP health checks can pass before the UDP listener reports startup.
	Eventually(getContainerLogs, "5s", "200ms").WithArguments(ctx, c).
		Should(ConsistOf(ContainSubstring("INFO server: Server started")))
}

// getContainerLogs returns the logs of the given container.
func getContainerLogs(ctx context.Context, c testcontainers.Container) (lines []string, err error) {
	if r, err := c.Logs(ctx); err == nil {
		scanner := bufio.NewScanner(r)
		for scanner.Scan() {
			line := scanner.Text()
			if len(strings.TrimSpace(line)) > 0 {
				lines = append(lines, line)
			}
		}

		if err := scanner.Err(); err != nil {
			return nil, err
		}

		return lines, nil
	}

	return nil, err
}

// withNetwork returns a CustomizeRequestOption which attaches the container to the given network with the given alias.
func withNetwork(alias string, e2eNet *testcontainers.DockerNetwork) testcontainers.CustomizeRequestOption {
	return testNet.WithNetwork([]string{alias}, e2eNet)
}

// generatePlainDNSStamp generates a Plain DNS stamp for the given IP address.
// This is used to test DNS stamp format in e2e tests with mokka containers.
// Note: For Plain DNS stamps, the library requires an IP address, not a hostname.
// The serverIP should be just the IP address; port 53 will be appended automatically.
func generatePlainDNSStamp(serverIP string) string {
	stamp := dnsstamps.ServerStamp{
		Proto:         dnsstamps.StampProtoTypePlain,
		ServerAddrStr: serverIP + ":53",
	}

	return stamp.String()
}

// getContainerNetworkIP gets the IP address of a container in the specified docker network.
func getContainerNetworkIP(
	ctx context.Context, container testcontainers.Container, networkName string,
) (string, error) {
	networks, err := container.Networks(ctx)
	if err != nil {
		return "", err
	}

	for _, network := range networks {
		if network == networkName {
			// Get the container's network settings
			inspect, err := container.Inspect(ctx)
			if err != nil {
				return "", err
			}

			// Get the IP for this network
			if netSettings, ok := inspect.NetworkSettings.Networks[network]; ok {
				if !netSettings.IPAddress.IsValid() {
					return "", fmt.Errorf("container has no IPv4 address in network %s", networkName)
				}

				return netSettings.IPAddress.String(), nil
			}
		}
	}

	return "", fmt.Errorf("container not found in network %s", networkName)
}

// dedent removes common leading whitespace from all lines in a multi-line string.
// This allows writing indented YAML in Go string literals while keeping
// correct YAML formatting after processing.
func dedent(s string) string {
	lines := strings.Split(s, "\n")

	// Find minimum indentation (ignoring empty lines)
	minIndent := -1
	for _, line := range lines {
		trimmed := strings.TrimLeft(line, " \t")
		if len(trimmed) == 0 {
			continue
		}
		indent := len(line) - len(trimmed)
		if minIndent == -1 || indent < minIndent {
			minIndent = indent
		}
	}

	// Remove common indentation
	result := make([]string, 0, len(lines))
	for _, line := range lines {
		switch {
		case len(strings.TrimSpace(line)) == 0:
			result = append(result, "")
		case minIndent > 0 && len(line) >= minIndent:
			result = append(result, line[minIndent:])
		default:
			result = append(result, line)
		}
	}

	// Trim leading/trailing empty lines
	for len(result) > 0 && result[0] == "" {
		result = result[1:]
	}
	for len(result) > 0 && result[len(result)-1] == "" {
		result = result[:len(result)-1]
	}

	return strings.Join(result, "\n")
}
