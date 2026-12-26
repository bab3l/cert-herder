package certimport

import (
	"cmp"
	"crypto/x509"
	"slices"
	"strings"
)

// version is what matters about a certificate when another one may replace it.
type version struct {
	*foundCert
	state      int // validNow, notYetValid or expired
	hasKey     bool
	clientAuth bool
}

const (
	validNow = iota
	notYetValid
	expired
)

func (a *assembler) version(f *foundCert) version {
	_, clientAuth := usage(f.cert)
	v := version{foundCert: f, hasKey: a.keys[f.keyID] != nil, clientAuth: clientAuth}
	switch {
	case a.opts.Now.After(f.cert.NotAfter):
		v.state = expired
	case a.opts.Now.Before(f.cert.NotBefore):
		v.state = notYetValid
	}
	return v
}

// supersedes implements the rules in the package documentation. It assumes that v is
// newer if both are in the same state.
func (v version) supersedes(old version) bool {
	if v.state == notYetValid || old.state == notYetValid || v.state > old.state {
		return false
	}
	if v.state < old.state {
		return true
	}
	return (v.hasKey || !old.hasKey) && (v.clientAuth || !old.clientAuth)
}

// usage returns the role for which a certificate is meant. Many server certificates
// also allow client authentication, and lose that at renewal because public CAs no
// longer offer it. So that is reported separately instead of making it another role.
func usage(c *x509.Certificate) (role string, clientAuth bool) {
	if len(c.ExtKeyUsage)+len(c.UnknownExtKeyUsage) == 0 || slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return "server", true
	}
	clientAuth = slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	if slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return "server", clientAuth
	}
	var uses []string
	for _, u := range c.ExtKeyUsage {
		uses = append(uses, u.String())
	}
	for _, oid := range c.UnknownExtKeyUsage {
		uses = append(uses, oid.String())
	}
	slices.Sort(uses)
	return strings.Join(uses, ","), clientAuth
}

// groupVersions returns one group for each certificate that is not superseded, followed
// by the ones it supersedes, newest first.
func (a *assembler) groupVersions(leaves []*foundCert) [][]*foundCert {
	related := map[string][]version{}
	var order []string
	for _, f := range leaves {
		n := names(f.cert)
		slices.Sort(n)
		keyType, _ := describeKey(f.cert.PublicKey)
		role, _ := usage(f.cert)
		id := keyType + "\n" + role + "\n" + strings.ToLower(strings.Join(n, "\n"))
		if len(n) == 0 {
			id = f.fingerprint
		}
		if related[id] == nil {
			order = append(order, id)
		}
		related[id] = append(related[id], a.version(f))
	}
	var out [][]*foundCert
	for _, id := range order {
		versions := related[id]
		slices.SortFunc(versions, func(x, y version) int {
			return cmp.Or(
				cmp.Compare(x.state, y.state),
				y.cert.NotBefore.Compare(x.cert.NotBefore),
				y.cert.NotAfter.Compare(x.cert.NotAfter),
				strings.Compare(x.fingerprint, y.fingerprint),
			)
		})
		// Few can be current besides those not yet valid: each must have a key or a
		// use that all newer ones lack.
		var current []version
		groups := map[*foundCert][]*foundCert{}
		for _, v := range versions {
			best := -1
			for i, c := range current {
				if c.supersedes(v) && (best < 0 || c.hasKey && !current[best].hasKey) {
					best = i
				}
			}
			switch {
			case best >= 0:
				groups[current[best].foundCert] = append(groups[current[best].foundCert], v.foundCert)
			case v.state == notYetValid:
				out = append(out, []*foundCert{v.foundCert})
			default:
				current = append(current, v)
			}
		}
		for _, c := range current {
			out = append(out, append([]*foundCert{c.foundCert}, groups[c.foundCert]...))
		}
	}
	return out
}
