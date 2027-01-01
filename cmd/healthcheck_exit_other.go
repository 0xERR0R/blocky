//go:build !linux

package cmd

// exitOnUnhealthy is a no-op: ending an unhealthy blocky is for the Linux container only.
func exitOnUnhealthy(_ bool) {}
