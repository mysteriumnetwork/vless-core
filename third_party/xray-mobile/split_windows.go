package XRay

import (
	"errors"
	"fmt"
	"net/netip"
	"os"

	"github.com/mysteriumnetwork/wireguard_svc/splittunnel"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

var (
	// What a tunnel for chosen programs is given instead of [defaultHalves],
	// with a metric that no other program follows. No IPv6: the exits have
	// none, and a program that finds no way tries IPv4 at once.
	includedRoutes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}

	// IPv6 is in it although it goes nowhere, as in a tunnel for all programs:
	// outside it would show the real address.
	carried = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
)

// Guarded by netMu. Like the exit route it does not die with the adapter.
var (
	splitSession *splittunnel.Session
	splitMode    splittunnel.Mode
)

// startSplitLocked keeps some programs out of the tunnel, or all others.
func startSplitLocked(luid winipcfg.LUID, cfg TunNetConfig) error {
	mode, programs := splittunnel.Exclude, cfg.Excluded
	if len(cfg.Included) > 0 {
		mode, programs = splittunnel.Include, cfg.Included
	}
	if len(programs) == 0 {
		return nil
	}
	if mode == splittunnel.Include {
		if err := splitNames(cfg.DNS); err != nil {
			return fmt.Errorf("split tunneling: %w", err)
		}
	}
	session, err := splittunnel.Start(splittunnel.Config{
		Mode:      mode,
		Programs:  programs,
		Tunnel:    luid,
		Carried:   carried,
		Resolvers: cfg.DNS,
		Log: func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "vless_core: "+format+"\n", args...)
		},
	})
	if err != nil {
		return fmt.Errorf("split tunneling: %w", err)
	}
	splitSession, splitMode = session, mode
	return nil
}

// splitNames installs the DNS policy ahead of the split, which leaves Windows no
// other servers to ask. Without the policy it still asks them, and waits 12
// seconds in each lookup. One that is with them by now has the time to end.
func splitNames(servers []netip.Addr) error {
	base := nrptBaseKey()
	if base == nrptPolicyKeyPath {
		// Windows takes a rule from there in its own time, too late for the split.
		return errors.New("the group policies of this machine have a say in DNS, so a tunnel cannot be for some programs only")
	}
	return writeNRPTRule(base, nrptRuleName, []string{nrptAllNamespaces}, servers)
}

func stopSplitLocked() {
	splitSession.Close()
	splitSession, splitMode = nil, 0
}
