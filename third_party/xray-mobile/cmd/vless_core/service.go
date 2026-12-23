//go:build windows

package main

import (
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
		return nil, err
	}
	// Fails if the name is taken: the pipe is created first-instance-only,
	// and a squatter must not be mistaken for us.
	return (&namedpipe.ListenConfig{SecurityDescriptor: descriptor}).Listen(pipePath)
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
		return false, uint32(windows.ERROR_PIPE_BUSY)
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
