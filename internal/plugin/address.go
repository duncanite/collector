package plugin

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"go.farcloser.world/xhttp"
)

// ErrNotHost is an address that is more, or less, than a host.
var ErrNotHost = errors.New("not a host, or a host and a port: the scheme is always https and is not given")

// HTTPS is the https origin of host, a name or an address with or without
// a port. A plugin that carries a credential takes a host and never a URL:
// there is then no way to write an address that sends the credential in
// the clear.
//
// Every such plugin pins the certificate of the host it is given, so a
// host no pin can be bound to is refused here, as a host, and not later as
// a fingerprint. Which hosts those are is xhttp's to say: it is asked.
func HTTPS(host string) (string, error) {
	if host == "" || strings.ContainsAny(host, "/?#@ \t") {
		return "", ErrNotHost
	}

	origin := "https://" + host

	parsed, err := url.Parse(origin)
	if err != nil || parsed == nil || parsed.Host != host || parsed.Hostname() == "" {
		return "", ErrNotHost
	}

	if _, err = xhttp.NewPin(host, strings.Repeat("0", hex.EncodedLen(sha256.Size))); err != nil {
		return "", fmt.Errorf("%w: %w", ErrNotHost, err)
	}

	return origin, nil
}
