package adapter

// QA-only flat native URLTest health authority. A health run is not an
// application-flow or connected-status witness. No arbitrary probe URL,
// direct outbound, nested group or source can acquire a grant here.
import (
	"context"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"net"
	"net/url"
	"strconv"
)

type ventoQAHealthKey struct{}
type ventoQAHealthRoot struct {
	root        Outbound
	link        string
	destination M.Socksaddr
}

func ventoQAHealthDestination(link string) (M.Socksaddr, error) {
	u, err := url.Parse(link)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return M.Socksaddr{}, ErrVentoTestSelectionDenied
	}
	// A plaintext URL is only for the fixed, disposable loopback test.
	if u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "127.0.0.1") {
		return M.Socksaddr{}, ErrVentoTestSelectionDenied
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	n, e := strconv.ParseUint(port, 10, 16)
	if e != nil || n == 0 {
		return M.Socksaddr{}, ErrVentoTestSelectionDenied
	}
	return M.ParseSocksaddrHostPortStr(u.Hostname(), port), nil
}

func VentoQABindHealthRun(owner, caller context.Context, root Outbound, link string) (context.Context, error) {
	if !VentoQAHasScope(owner) {
		if VentoQAHasScope(caller) {
			return caller, ErrVentoTestSelectionDenied
		}
		return caller, nil
	}
	if root == nil || root.Type() != "urltest" || link == "" {
		return caller, ErrVentoTestSelectionDenied
	}
	if _, ok := root.(OutboundGroup); !ok {
		return caller, ErrVentoTestSelectionDenied
	}
	expected, err := ventoQAHealthDestination(link)
	if err != nil {
		return caller, err
	}
	ctx, err := VentoQABindIngress(owner, caller)
	if err != nil {
		return caller, err
	}
	if prior, ok := caller.Value(ventoQAHealthKey{}).(ventoQAHealthRoot); ok {
		// A nested group may not inherit a sibling's health authority.
		if prior.root != root || prior.link != link {
			return caller, ErrVentoTestSelectionDenied
		}
	}
	// Validate the actual group root as an authorized path prefix; the stored
	// context remains unbound until an individual leaf is checked.
	if _, _, err = VentoQABindRoute(ctx, []Outbound{root}); err != nil {
		return caller, err
	}
	return context.WithValue(ctx, ventoQAHealthKey{}, ventoQAHealthRoot{root: root, link: link, destination: expected}), nil
}

func VentoQAHealthDial(ctx context.Context, link string, dialer N.Dialer, network string, destination M.Socksaddr) (net.Conn, error) {
	if !VentoQAHasScope(ctx) {
		return dialer.DialContext(ctx, network, destination)
	}
	grant, ok := ctx.Value(ventoQAHealthKey{}).(ventoQAHealthRoot)
	leaf, leafOK := dialer.(Outbound)
	if !ok || !leafOK || leaf == nil || grant.root == nil || grant.link != link || grant.destination.String() != destination.String() || leaf.Type() == "direct" || network != "tcp" {
		return nil, ErrVentoTestSelectionDenied
	}
	if _, group := leaf.(OutboundGroup); group {
		return nil, ErrVentoTestSelectionDenied
	}
	root, ok := grant.root.(OutboundGroup)
	if !ok {
		return nil, ErrVentoTestSelectionDenied
	}
	member := false
	for _, tag := range root.All() {
		if tag == leaf.Tag() {
			member = true
			break
		}
	}
	if !member {
		return nil, ErrVentoTestSelectionDenied
	}
	bound, selected, err := VentoQABindRoute(ctx, []Outbound{grant.root, leaf})
	if err != nil {
		return nil, err
	}
	return VentoQADial(bound, selected, network, destination)
}
