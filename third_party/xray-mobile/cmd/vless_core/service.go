//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.zx2c4.com/wireguard/ipc/namedpipe"

	"github.com/mysteriumnetwork/vless-core/xray-mobile/internal/control"
)

const (
	// Both are a contract with vless_dart's windows/core_service.cpp, which
	// registers the service under this name and attaches to this pipe.
	serviceName = "MysteriumVPNVless"
	pipePath    = `\\.\pipe\MysteriumVPNVless`

	// SYSTEM and elevated administrators only, at high integrity, as
	// wireguard-go's UAPI pipe. Whoever can write here routes the machine's
	// traffic through a proxy of their choosing.
	pipeSecurity = "O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NWNRNX;;;HI)"

	// With no tunnel up and no app attached, the service has nothing to do.
	// Long enough for the plugin to attach after starting it, and to ride
	// out an app restart.
	idleExit = 30 * time.Second

	// What a stop is said to need at most, a start in flight included: some
	// of its steps cannot be called off. As long as Windows waits for a
	// preshutdown by default.
	stopWaitHint = 10 * time.Second
)

// runService hosts the core as a Windows service, so the tunnel outlives the
// app: a crash, Task Manager or a logoff no longer takes the machine's
// routing with it. The app's own way out still disconnects first.
func runService() error {
	return svc.Run(serviceName, service{listen: listen, engine: engine{elevated: true}})
}

func listen() (net.Listener, error) {
	descriptor, err := windows.SecurityDescriptorFromString(pipeSecurity)
	if err != nil {
		return nil, fmt.Errorf("pipe security: %w", err)
	}
	// Fails if the name is taken, with ERROR_ACCESS_DENIED: the pipe is
	// created first-instance-only, and a squatter must not be mistaken for us.
	listener, err := (&namedpipe.ListenConfig{SecurityDescriptor: descriptor}).Listen(pipePath)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	return listener, nil
}

type service struct {
	listen func() (net.Listener, error)
	engine control.Engine
}

func (s service) Execute(
	_ []string,
	requests <-chan svc.ChangeRequest,
	changes chan<- svc.Status,
) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}

	// Created before Running is reported, so a plugin that waits for Running
	// can attach at once.
	listener, err := s.listen()
	if err != nil {
		report(err)
		return false, exitCode(err)
	}

	quit := make(chan struct{})
	served := make(chan struct{})
	leaving := make(chan chan struct{})
	go func() {
		defer close(served)
		control.Serve(listener, s.engine, quit, idleExit, func() {
			reported := make(chan struct{})
			leaving <- reported
			<-reported
		})
	}()

	// Preshutdown as well as shutdown. It comes first, and Windows waits for
	// the service to stop, 10 seconds unless it is configured otherwise. A
	// shutdown alone may leave no time to remove the DNS policy.
	status := svc.Status{
		State:   svc.Running,
		Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPreShutdown,
	}
	changes <- status
	stopping := func() {
		status = svc.Status{State: svc.StopPending, WaitHint: uint32(stopWaitHint.Milliseconds())}
		changes <- status
	}

	// Until served, stopping or not: the Service Control Manager goes on
	// asking while a tunnel is being taken down.
	for {
		select {
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				changes <- status
			case svc.Stop, svc.Shutdown, svc.PreShutdown:
				// A stop from the Service Control Manager, an uninstall or
				// the machine going down: the tunnel goes too, DNS policy
				// first, so nothing is left pointing into it.
				if status.State != svc.StopPending {
					stopping()
					close(quit)
				}
			}
		case reported := <-leaving:
			// Idle. Said before a client is turned away, so a plugin that is
			// waits for the stop and starts the service again.
			if status.State != svc.StopPending {
				stopping()
			}
			close(reported)
		case <-served:
			return false, 0
		}
	}
}

// exitCode is what the Service Control Manager is told of a failure: the
// system's own error when there is one underneath.
func exitCode(err error) uint32 {
	var errno windows.Errno
	if errors.As(err, &errno) && errno != 0 {
		return uint32(errno)
	}
	return uint32(windows.ERROR_EXCEPTION_IN_SERVICE)
}

// serviceRunning is whether the service exists and is anything but stopped.
// Starting and stopping count: it clears its own DNS policy on the way.
func serviceRunning(name string) (bool, error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, fmt.Errorf("open the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(manager)

	namePointer, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false, err
	}
	handle, err := windows.OpenService(manager, namePointer, windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open the %s service: %w", name, err)
	}
	defer windows.CloseServiceHandle(handle)

	var status windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(handle, &status); err != nil {
		return false, fmt.Errorf("query the %s service: %w", name, err)
	}
	return status.CurrentState != windows.SERVICE_STOPPED, nil
}

// byHand is the engine of a core that was not started as the service. The
// adapter and the DNS policy it would use are the service's own, so it leaves
// both alone unless the tunnel is its own.
type byHand struct {
	control.Engine
	serviceRunning func() (bool, error)
	// Whether there is a tunnel of this process's to take down.
	up bool
}

func (b *byHand) Start(ctx context.Context, config string, onLost func(error)) error {
	running, err := b.serviceRunning()
	if err != nil {
		return err
	}
	if running {
		return fmt.Errorf("the core is already running as the %s service", serviceName)
	}
	// One that fails has undone whatever it did.
	err = b.Engine.Start(ctx, config, onLost)
	b.up = err == nil
	return err
}

func (b *byHand) Stop() {
	if !b.up {
		return
	}
	b.Engine.Stop()
	b.up = false
}
