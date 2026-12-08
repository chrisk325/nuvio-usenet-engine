package engine

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// NZB hosts are looked up the way the app looks up addon hosts. The engine
// otherwise asks the system resolver, so a network whose DNS blocks or does
// not know an indexer's name (ISP block lists do this) fails every download
// that the app itself can reach through its DNS-over-HTTPS setting.

// dohEndpoint is a DNS-over-HTTPS service, reached at its fixed addresses so
// no lookup is needed to find it. The same providers as the app's DNS setting.
type dohEndpoint struct {
	host      string
	bootstrap []string // host:port
}

var dohEndpoints = map[string]dohEndpoint{
	"cloudflare": {"cloudflare-dns.com", []string{"1.1.1.1:443", "1.0.0.1:443"}},
	"google":     {"dns.google", []string{"8.8.8.8:443", "8.8.4.4:443"}},
	"adguard":    {"dns.adguard-dns.com", []string{"94.140.14.14:443", "94.140.15.15:443"}},
	"quad9":      {"dns.quad9.net", []string{"9.9.9.9:443", "149.112.112.112:443"}},
}

// dohFallback is asked when the system resolver says a public name does not
// exist and the app chose no provider.
var dohFallback = []string{"cloudflare", "google"}

type dnsPreferenceKey struct{}

// withDNSPreference names the app's DNS-over-HTTPS provider for the NZB
// download made with ctx: "cloudflare", "google", "adguard" or "quad9".
// Anything else, "system" included, leaves the system resolver first.
func withDNSPreference(ctx context.Context, provider string) context.Context {
	if _, ok := dohEndpoints[provider]; !ok {
		return ctx
	}
	return context.WithValue(ctx, dnsPreferenceKey{}, provider)
}

func dnsPreference(ctx context.Context) string {
	provider, _ := ctx.Value(dnsPreferenceKey{}).(string)
	return provider
}

// nzbResolver finds the addresses of NZB hosts over DNS-over-HTTPS.
type nzbResolver struct {
	endpoints map[string]dohEndpoint
	fallback  []string
	client    func(dohEndpoint) *http.Client
}

func newNZBResolver(tlsConfig *tls.Config) *nzbResolver {
	r := &nzbResolver{endpoints: dohEndpoints, fallback: dohFallback}
	r.client = func(endpoint dohEndpoint) *http.Client {
		var config *tls.Config
		if tlsConfig != nil {
			config = tlsConfig.Clone()
		} else {
			config = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		config.ServerName = endpoint.host
		dialer := net.Dialer{Timeout: 5 * time.Second}
		transport := &http.Transport{
			TLSClientConfig: config, ForceAttemptHTTP2: true, MaxIdleConns: 2, IdleConnTimeout: 30 * time.Second,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var first error
				for _, address := range endpoint.bootstrap {
					conn, err := dialer.DialContext(ctx, network, address)
					if err == nil {
						return conn, nil
					}
					if first == nil {
						first = err
					}
				}
				return nil, first
			},
		}
		return &http.Client{Transport: transport, Timeout: 8 * time.Second}
	}
	return r
}

// lookup asks [provider] for the IPv4 and IPv6 addresses of host. A name the
// provider says does not exist is a *net.DNSError with IsNotFound.
func (r *nzbResolver) lookup(ctx context.Context, provider, host string) ([]netip.Addr, error) {
	endpoint, ok := r.endpoints[provider]
	if !ok {
		return nil, fmt.Errorf("unknown DNS provider")
	}
	client := r.client(endpoint)
	defer client.CloseIdleConnections()
	v4, err := r.query(ctx, client, endpoint, host, dnsmessage.TypeA)
	if err != nil {
		return nil, err
	}
	// Many names have no IPv6 address; its failure does not hide the IPv4 ones.
	v6, _ := r.query(ctx, client, endpoint, host, dnsmessage.TypeAAAA)
	addresses := append(v4, v6...)
	if len(addresses) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return addresses, nil
}

func (r *nzbResolver) query(ctx context.Context, client *http.Client, endpoint dohEndpoint, host string, kind dnsmessage.Type) ([]netip.Addr, error) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil, err
	}
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: kind, Class: dnsmessage.ClassINET}},
	}
	packed, err := message.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://"+endpoint.host+"/dns-query?dns="+base64.RawURLEncoding.EncodeToString(packed), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DNS over HTTPS answered HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	var answer dnsmessage.Message
	if err := answer.Unpack(body); err != nil {
		return nil, err
	}
	switch answer.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return nil, nil
	default:
		return nil, fmt.Errorf("DNS over HTTPS answered %v", answer.RCode)
	}
	var addresses []netip.Addr
	for _, record := range answer.Answers {
		switch body := record.Body.(type) {
		case *dnsmessage.AResource:
			if kind == dnsmessage.TypeA {
				addresses = append(addresses, netip.AddrFrom4(body.A))
			}
		case *dnsmessage.AAAAResource:
			if kind == dnsmessage.TypeAAAA {
				addresses = append(addresses, netip.AddrFrom16(body.AAAA))
			}
		}
	}
	return addresses, nil
}

// nzbDial connects to an NZB host. With a provider chosen in the app, its
// answer is used first and the system resolver only when the provider cannot
// be reached, as the app does. Otherwise the system resolver is asked first
// and the public providers only for a public name it says does not exist.
// Every address still passes the private-network policy.
func nzbDial(allowPrivate bool, resolver *nzbResolver, direct func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil || resolver == nil {
			return direct(ctx, network, address)
		}
		if _, err := netip.ParseAddr(host); err == nil || strings.EqualFold(host, "localhost") {
			return direct(ctx, network, address)
		}
		if provider := dnsPreference(ctx); provider != "" {
			addresses, err := resolver.lookup(ctx, provider, host)
			var dnsErr *net.DNSError
			outcome := dohUnreachable
			switch {
			case err == nil:
				return dialAddresses(ctx, network, port, addresses, direct)
			case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
				// The app's provider does not know it either; the system resolver may (a local name).
				outcome = dohNotFound
			case ctx.Err() != nil:
				return nil, err
			}
			conn, err := direct(ctx, network, address)
			return conn, withLookupOutcome(err, host, outcome)
		}
		conn, err := direct(ctx, network, address)
		var dnsErr *net.DNSError
		if err == nil || !errors.As(err, &dnsErr) || !dnsErr.IsNotFound || ctx.Err() != nil {
			return conn, err
		}
		if !strings.Contains(strings.Trim(host, "."), ".") {
			return nil, withLookupOutcome(err, host, dohLocalName)
		}
		outcome := dohUnreachable
		for _, provider := range resolver.fallback {
			addresses, lookupErr := resolver.lookup(ctx, provider, host)
			if lookupErr == nil {
				return dialAddresses(ctx, network, port, addresses, direct)
			}
			if errors.As(lookupErr, &dnsErr) && dnsErr.IsNotFound {
				outcome = dohNotFound
				break
			}
			if ctx.Err() != nil {
				break
			}
		}
		return nil, withLookupOutcome(err, host, outcome)
	}
}

// dohOutcome is what DNS over HTTPS said about a name the system did not find.
type dohOutcome int

const (
	dohNotFound    dohOutcome = iota // It does not know the name either.
	dohUnreachable                   // No provider could be reached.
	dohLocalName                     // A single-label name, never sent to public DNS.
)

// nzbLookupError is a name the NZB download could not find, with where it
// was looked for, so the reason the app shows tells a blocked name from one
// that only a home network knows.
type nzbLookupError struct {
	host    string
	outcome dohOutcome
	cause   error
}

func (e *nzbLookupError) Error() string { return e.cause.Error() }
func (e *nzbLookupError) Unwrap() error { return e.cause }

func withLookupOutcome(err error, host string, outcome dohOutcome) error {
	var dnsErr *net.DNSError
	if err == nil || !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
		return err
	}
	return &nzbLookupError{host: host, outcome: outcome, cause: err}
}

// describe names the host and where it was looked for. A host name is not
// secret, unlike the rest of an NZB link.
func (e *nzbLookupError) describe() string {
	host := e.host
	if len(host) > 80 || strings.ContainsAny(host, "<>@/ ") {
		host = "the NZB server"
	}
	switch e.outcome {
	case dohNotFound:
		return host + " does not exist in public DNS either; the addon links to a name only its own network knows"
	case dohLocalName:
		return host + " is a local name that only the addon's own network knows"
	default:
		return host + " was not found, and DNS over HTTPS could not be reached to check it"
	}
}

// dialAddresses connects to the first address that answers, IPv4 first: the
// networks whose DNS needs working around are often the ones without IPv6.
func dialAddresses(ctx context.Context, network, port string, addresses []netip.Addr, direct func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	ordered := make([]netip.Addr, 0, len(addresses))
	for _, a := range addresses {
		if a.Unmap().Is4() {
			ordered = append(ordered, a)
		}
	}
	for _, a := range addresses {
		if !a.Unmap().Is4() {
			ordered = append(ordered, a)
		}
	}
	var first error
	for _, a := range ordered {
		conn, err := direct(ctx, network, net.JoinHostPort(a.Unmap().String(), port))
		if err == nil {
			return conn, nil
		}
		if first == nil {
			first = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, first
}
