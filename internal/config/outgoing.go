package config

import (
	"net/netip"
	"os"
	"strings"

	"github.com/bab3l/cert-herder/internal/outgoing"
)

func loadOutgoing() (p outgoing.Policy, err error) {
	if p.CustomACME, err = parseNetworks(outgoing.EnvCustomACMENetworks); err != nil {
		return p, err
	}
	if strings.TrimSpace(os.Getenv(outgoing.EnvPrivateNetworks)) == "none" {
		p.Private = []netip.Prefix{}
		return p, nil
	}
	p.Private, err = parseNetworks(outgoing.EnvPrivateNetworks)
	return p, err
}
