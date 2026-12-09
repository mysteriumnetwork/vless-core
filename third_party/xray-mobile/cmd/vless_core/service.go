//go:build windows

package main

import (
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
)

// runService hosts the core as a Windows service, so the tunnel outlives the
// app: a crash, Task Manager or a logoff no longer takes the machine's
// routing with it. The app's own way out still disconnects first.
func runService() error {
	return svc.Run(serviceName, service{})
}

type service struct{}

func (service) Execute(
	_ []string,
	requests <-chan svc.ChangeRequest,
	changes chan<- svc.Status,
) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}

	descriptor, err := windows.SecurityDescriptorFromString(pipeSecurity)
	if err != nil {
		return false, uint32(windows.ERROR_INVALID_SECURITY_DESCR)
	}
	// Created before Running is reported, so a plugin that waits for Running
	// can attach at once. Fails if the name is taken: the pipe is created
	// first-instance-only, and a squatter must not be mistaken for us.
	listener, err := (&namedpipe.ListenConfig{SecurityDescriptor: descriptor}).Listen(pipePath)
	if err != nil {
		return false, uint32(windows.ERROR_PIPE_BUSY)
	}

	quit := make(chan struct{})
	served := make(chan struct{})
	go func() {
		defer close(served)
		control.Serve(listener, engine{elevated: true}, quit, idleExit)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	for {
		select {
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				changes <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				// A stop from the Service Control Manager, an uninstall or
				// the machine going down: the tunnel goes too, DNS policy
				// first, so nothing is left pointing into it.
				changes <- svc.Status{State: svc.StopPending}
				close(quit)
				<-served
				return false, 0
			}
		case <-served:
			changes <- svc.Status{State: svc.StopPending}
			return false, 0
		}
	}
}
