package cmd

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/0xERR0R/blocky/log"
	"github.com/miekg/dns"
	"github.com/spf13/cobra"
)

const (
	defaultDNSPort   = 53
	defaultIPAddress = "127.0.0.1"

	// healthcheckTimeout limits the whole query. It must stay well below the timeout of
	// the image's HEALTHCHECK (3s): Docker kills a healthcheck that exceeds it, and a
	// killed one can't count its failure for BLOCKY_EXIT_ON_UNHEALTHY.
	healthcheckTimeout = 2 * time.Second
)

func NewHealthcheckCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "healthcheck",
		Short: "performs healthcheck",
		// Load the configuration like every other subcommand, so the defaults below can
		// follow `ports.dns`. A missing or unusable config must not break the
		// healthcheck: it then keeps working with the flag defaults, exactly as before,
		// and logs why it can't use the config.
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			_ = args

			if err := initConfig(); err != nil {
				log.Log().Warnf("using the flag defaults: %v", err)
			}

			return nil
		},
		RunE: healthcheck,
	}

	c.Flags().Uint16P("port", "p", defaultDNSPort, "blocky port")
	c.Flags().StringP("bindip", "b", defaultIPAddress, "blocky host binding ip address")

	return c
}

func healthcheck(cmd *cobra.Command, args []string) error {
	_ = args
	port, _ := cmd.Flags().GetUint16("port")
	bindIP, _ := cmd.Flags().GetString("bindip")

	// An explicitly given flag always wins; otherwise follow the loaded configuration.
	if !cmd.Flags().Changed("port") {
		port = dnsPort
	}

	if !cmd.Flags().Changed("bindip") {
		bindIP = dnsHost
	}

	c := new(dns.Client)
	c.Net = "tcp"
	m := new(dns.Msg)
	m.SetQuestion("healthcheck.blocky.", dns.TypeA)

	addr := net.JoinHostPort(bindIP, strconv.FormatUint(uint64(port), 10))

	// dns.Client.Timeout would apply to the dial and to the reply separately.
	ctx, cancel := context.WithTimeout(cmd.Context(), healthcheckTimeout)
	defer cancel()

	_, _, err := c.ExchangeContext(ctx, m, addr)

	exitOnUnhealthy(err == nil)

	if err == nil {
		fmt.Println("OK")
	} else {
		fmt.Println("NOT OK")

		return fmt.Errorf("healthcheck failed for %s: %w", addr, err)
	}

	return nil
}
