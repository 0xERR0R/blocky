//go:build linux

package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/0xERR0R/blocky/log"
	"golang.org/x/sys/unix"
)

const (
	// exitOnUnhealthyEnvVar holds the number of consecutive failed healthchecks after
	// which the blocky process of the container is ended. A value below 1 disables it.
	exitOnUnhealthyEnvVar = "BLOCKY_EXIT_ON_UNHEALTHY"

	// containerMainPID is the container's main process: blocky, or an init process
	// that forwards signals to it.
	containerMainPID = 1

	// forceExitDelay is how long blocky gets to end by itself before it is forced to.
	// It must be longer than the graceful shutdown of the server.
	forceExitDelay = shutdownTimeout + 5*time.Second

	unhealthyStateFileMode = 0o600
)

// unhealthyExit ends the container's main process after too many consecutive failed
// healthchecks, so that the container's restart policy starts it again.
type unhealthyExit struct {
	// stateFile carries the state from one healthcheck process to the next.
	stateFile string
	// statFile is the /proc stat file of the main process.
	statFile string
	signal   func(sig os.Signal) error
	now      func() time.Time
}

// unhealthyState is what the healthchecks of one main process have seen so far.
// It only exists once a healthcheck has succeeded.
type unhealthyState struct {
	// ProcessStart identifies the main process that the state belongs to.
	ProcessStart string `json:"processStart"`
	// Failures is the number of consecutive failed healthchecks.
	Failures int `json:"failures"`
	// TerminatedAt is when the main process was asked to end, zero if it wasn't.
	TerminatedAt time.Time `json:"terminatedAt"`
}

// onUnhealthy is a variable so tests can replace what it reads and signals.
//
//nolint:gochecknoglobals
var onUnhealthy = unhealthyExit{
	// /dev/shm is writable even in a container with a read-only root filesystem
	stateFile: filepath.Join("/dev/shm", fmt.Sprintf("blocky-healthcheck-%d.json", os.Getuid())),
	statFile:  fmt.Sprintf("/proc/%d/stat", containerMainPID),
	signal:    func(sig os.Signal) error { return signalProcess(containerMainPID, sig) },
	now:       time.Now,
}

// exitOnUnhealthy ends blocky if this healthcheck result reaches the configured threshold.
// An error is only logged, as it must not change the result of the healthcheck.
func exitOnUnhealthy(healthy bool) {
	if err := onUnhealthy.handle(healthy, exitOnUnhealthyThreshold()); err != nil {
		log.Log().Warnf("%s: %v", exitOnUnhealthyEnvVar, err)
	}
}

func signalProcess(pid int, sig os.Signal) error {
	process, err := os.FindProcess(pid)
	if err != nil {
		return err
	}

	return process.Signal(sig)
}

// exitOnUnhealthyThreshold returns the configured threshold, or 0 if it is disabled
func exitOnUnhealthyThreshold() int {
	val := strings.TrimSpace(os.Getenv(exitOnUnhealthyEnvVar))
	if val == "" {
		return 0
	}

	threshold, err := strconv.Atoi(val)
	if err != nil {
		log.Log().Warnf("ignoring %s: '%s' is not a valid number", exitOnUnhealthyEnvVar, val)

		return 0
	}

	return max(threshold, 0)
}

// handle records the result of a healthcheck and ends the main process if the threshold
// is reached. Without a usable state it never does.
func (u unhealthyExit) handle(healthy bool, threshold int) error {
	if threshold < 1 {
		return nil
	}

	unlock, err := u.lock()
	if err != nil {
		return err
	}
	defer unlock()

	processStart, err := u.processStart()
	if err != nil {
		return err
	}

	if healthy {
		return u.save(unhealthyState{ProcessStart: processStart})
	}

	state, err := u.load()
	if err != nil {
		return err
	}

	if state.ProcessStart != processStart {
		// This process was never healthy, so it may still be starting.
		return nil
	}

	if !state.TerminatedAt.IsZero() {
		return u.forceExit(state)
	}

	state.Failures++

	if err := u.save(state); err != nil {
		return err
	}

	if state.Failures < threshold {
		return nil
	}

	log.Log().Warnf("%d consecutive healthchecks failed, terminating blocky", state.Failures)

	if err := u.signal(syscall.SIGTERM); err != nil {
		return fmt.Errorf("can't terminate blocky: %w", err)
	}

	state.TerminatedAt = u.now()

	return u.save(state)
}

// forceExit ends a main process that didn't react to SIGTERM in time. The kernel ignores
// a SIGKILL for PID 1 from inside the container, but the Go runtime exits on SIGQUIT
// without the help of any goroutine, and dumps their stacks.
func (u unhealthyExit) forceExit(state unhealthyState) error {
	if u.now().Sub(state.TerminatedAt) < forceExitDelay {
		return nil
	}

	log.Log().Warn("blocky didn't terminate in time, forcing it to exit")

	if err := u.signal(syscall.SIGQUIT); err != nil {
		return fmt.Errorf("can't force blocky to exit: %w", err)
	}

	return nil
}

// processStart returns the start time of the main process, in clock ticks since boot
func (u unhealthyExit) processStart() (string, error) {
	// index of starttime, which is field 22, counted from field 3 that follows the name
	const startTimeIdx = 19

	stat, err := os.ReadFile(u.statFile)
	if err != nil {
		return "", fmt.Errorf("can't identify the main process: %w", err)
	}

	// the name is in parentheses and can contain spaces and parentheses itself
	fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
	if len(fields) <= startTimeIdx {
		return "", fmt.Errorf("can't identify the main process: unexpected content of '%s'", u.statFile)
	}

	return fields[startTimeIdx], nil
}

// lock waits until no other healthcheck process uses the state. The kernel releases the
// lock if its holder is killed.
func (u unhealthyExit) lock() (unlock func(), err error) {
	// a separate file, as save replaces the state file
	file, err := os.OpenFile(u.stateFile+".lock", os.O_CREATE|os.O_RDWR, unhealthyStateFileMode)
	if err != nil {
		return nil, fmt.Errorf("can't open healthcheck lock: %w", err)
	}

	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX); err != nil {
		_ = file.Close()

		return nil, fmt.Errorf("can't lock healthcheck state: %w", err)
	}

	return func() { _ = file.Close() }, nil
}

// load returns the stored state, which is empty if there is none or it is damaged
func (u unhealthyExit) load() (unhealthyState, error) {
	data, err := os.ReadFile(u.stateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return unhealthyState{}, nil
	}

	if err != nil {
		return unhealthyState{}, fmt.Errorf("can't read healthcheck state: %w", err)
	}

	var state unhealthyState
	if err := json.Unmarshal(data, &state); err != nil {
		log.Log().Warnf("ignoring damaged healthcheck state: %v", err)

		return unhealthyState{}, nil
	}

	return state, nil
}

// save replaces the stored state at once, as Docker kills a healthcheck that times out
func (u unhealthyExit) save(state unhealthyState) error {
	data, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("can't encode healthcheck state: %w", err)
	}

	tmpFile := u.stateFile + ".tmp"
	if err := os.WriteFile(tmpFile, data, unhealthyStateFileMode); err != nil {
		return fmt.Errorf("can't write healthcheck state: %w", err)
	}

	if err := os.Rename(tmpFile, u.stateFile); err != nil {
		return fmt.Errorf("can't write healthcheck state: %w", err)
	}

	return nil
}
