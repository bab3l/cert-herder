package certimport

import (
	"cmp"
	"crypto/x509"
	"slices"
	"strings"
	"time"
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
	return newVersion(f, a.keys[f.keyID] != nil, a.opts.Now)
}

func newVersion(f *foundCert, hasKey bool, now time.Time) version {
	_, clientAuth := usage(f.cert)
	v := version{foundCert: f, hasKey: hasKey, clientAuth: clientAuth}
	switch {
	case now.After(f.cert.NotAfter):
		v.state = expired
	case now.Before(f.cert.NotBefore):
		v.state = notYetValid
	}
	return v
}

// compareVersions puts the version first that can supersede the other.
func compareVersions(x, y version) int {
	return cmp.Or(
		cmp.Compare(x.state, y.state),
		y.cert.NotBefore.Compare(x.cert.NotBefore),
		y.cert.NotAfter.Compare(x.cert.NotAfter),
	)
}

// Relation says how a certificate relates to another one.
type Relation int

const (
	Unrelated   Relation = iota // not versions of each other
	Newer                       // supersedes the other
	Older                       // superseded by the other
	Independent                 // versions of each other, but neither supersedes the other
	OtherIssuer                 // the same in everything but the CA, so neither supersedes the other
)

// CompareTo relates c to a certificate that is not in the report, by the rules in the
// package documentation. Besides, c is never newer if only the other has its private key,
// even if that has expired: whoever uses the other needs a key.
func (c *Certificate) CompareTo(other *x509.Certificate, otherHasKey bool, now time.Time) Relation {
	if c.cert == nil || versionGroup(c.cert) == "" || versionGroup(c.cert) != versionGroup(other) {
		return Unrelated
	}
	if issuerID(c.cert) != issuerID(other) {
		return OtherIssuer
	}
	x, y := newVersion(&foundCert{cert: c.cert}, c.HasKey, now), newVersion(&foundCert{cert: other}, otherHasKey, now)
	switch order := compareVersions(x, y); {
	case order < 0 && x.supersedes(y) && (x.hasKey || !y.hasKey):
		return Newer
	case order > 0 && y.supersedes(x):
		return Older
	}
	return Independent
}

// supersedes implements the rules in the package documentation. It assumes that v is
// newer if both are in the same state, and that both have the same issuer.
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

// versionGroup is equal for certificates that are versions of each other if they also have
// the same issuer. It is empty for one without a name.
func versionGroup(c *x509.Certificate) string {
	n := names(c)
	if len(n) == 0 {
		return ""
	}
	slices.Sort(n)
	keyType, _ := describeKey(c.PublicKey)
	role, _ := usage(c)
	return keyType + "\n" + role + "\n" + strings.ToLower(strings.Join(n, "\n"))
}

// groupVersions returns one group for each certificate that is not superseded, followed
// by the ones it supersedes, newest first.
func (a *assembler) groupVersions(leaves []*foundCert) [][]*foundCert {
	related := map[string][]version{}
	var order []string
	for _, f := range leaves {
		id := f.fingerprint
		if group := versionGroup(f.cert); group != "" {
			id = group + "\n" + issuerID(f.cert)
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
			return cmp.Or(compareVersions(x, y), strings.Compare(x.fingerprint, y.fingerprint))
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
