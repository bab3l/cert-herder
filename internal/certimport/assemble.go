package certimport

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"net"
	"slices"
	"strings"
	"time"
)

const maxChainLength = 10

// caID identifies an authority by raw subject and key identifier, which may be empty.
type caID struct{ subject, keyID string }

// assembler works out how the collected certificates and keys relate.
type assembler struct {
	*collector
	ctx       context.Context
	all       []*foundCert // by fingerprint
	cas       map[caID][]*foundCert
	named     map[string][]*foundCert // authorities by raw subject
	issuers   map[*foundCert][]*foundCert
	hasIssued map[*foundCert]bool
	checks    int // signature checks still allowed
	exhausted bool
}

func (c *collector) assemble(ctx context.Context) (*Report, error) {
	a := &assembler{
		collector: c,
		ctx:       ctx,
		cas:       map[caID][]*foundCert{},
		named:     map[string][]*foundCert{},
		issuers:   map[*foundCert][]*foundCert{},
		hasIssued: map[*foundCert]bool{},
		// A certificate normally has one possible issuer. The limit stops input in which
		// every certificate claims to be issued by every other.
		checks: 1000 + 2*len(c.certs),
	}
	for _, f := range c.certs {
		slices.Sort(f.files)
		f.files = slices.Compact(f.files)
		a.all = append(a.all, f)
	}
	slices.SortFunc(a.all, func(x, y *foundCert) int { return strings.Compare(x.fingerprint, y.fingerprint) })
	for _, f := range a.all {
		if f.cert.Version >= 3 && !f.cert.IsCA {
			continue
		}
		id := caID{subject: string(f.cert.RawSubject), keyID: string(f.cert.SubjectKeyId)}
		a.cas[id] = append(a.cas[id], f)
		a.named[id.subject] = append(a.named[id.subject], f)
	}
	for _, f := range a.all {
		if err := a.findIssuers(f); err != nil {
			return nil, err
		}
	}
	a.certificates()
	a.orphanKeys()
	slices.SortStableFunc(c.report.Files, func(x, y File) int { return strings.Compare(x.Path, y.Path) })
	return c.report, nil
}

func (a *assembler) findIssuers(f *foundCert) error {
	if a.selfSigned(f) {
		if err := a.checkIssuer(f, f); err != nil || len(a.issuers[f]) > 0 {
			return err // a self-signed certificate needs no other issuer
		}
	}
	issuer, keyID := string(f.cert.RawIssuer), string(f.cert.AuthorityKeyId)
	candidates := [][]*foundCert{a.named[issuer]}
	if keyID != "" { // an authority without an identifier may still be the one
		candidates = [][]*foundCert{a.cas[caID{issuer, keyID}], a.cas[caID{issuer, ""}]}
	}
	for _, candidates := range candidates {
		for _, ca := range candidates {
			if ca == f {
				continue
			}
			if a.exhausted {
				return nil
			}
			if err := a.checkIssuer(f, ca); err != nil {
				return err
			}
		}
	}
	slices.SortFunc(a.issuers[f], a.compareIssuers)
	return nil
}

// checkIssuer records ca as an issuer of f if the signature is right.
func (a *assembler) checkIssuer(f, ca *foundCert) error {
	if err := a.ctx.Err(); err != nil {
		return err
	}
	if a.checks == 0 {
		if !a.exhausted {
			a.exhausted, a.report.Truncated = true, true
			a.report.Findings.add(CodeLimit, Error, "too many certificates claim the same issuer; some chains were not checked")
		}
		return nil
	}
	a.checks--
	// CheckSignatureFrom would refuse SHA-1, which old chains still use.
	if ca.cert.CheckSignature(f.cert.SignatureAlgorithm, f.cert.RawTBSCertificate, f.cert.Signature) == nil {
		a.issuers[f] = append(a.issuers[f], ca)
		if ca != f {
			a.hasIssued[ca] = true
		}
	}
	return nil
}

// compareIssuers puts the best issuer first: valid now, then roots, because they make
// the shortest chain, then the one that is valid longest.
func (a *assembler) compareIssuers(x, y *foundCert) int {
	rank := func(f *foundCert) int {
		n := 0
		if a.opts.Now.Before(f.cert.NotBefore) || a.opts.Now.After(f.cert.NotAfter) {
			n += 2
		}
		if !a.selfSigned(f) {
			n++
		}
		return n
	}
	return cmp.Or(
		cmp.Compare(rank(x), rank(y)),
		y.cert.NotAfter.Compare(x.cert.NotAfter),
		strings.Compare(x.fingerprint, y.fingerprint),
	)
}

// selfSigned goes by the names, as the signature may not have been checked yet.
func (a *assembler) selfSigned(f *foundCert) bool {
	return bytes.Equal(f.cert.RawSubject, f.cert.RawIssuer)
}

// chain returns the intermediates and the root, if it was found.
func (a *assembler) chain(f *foundCert) (chain []*foundCert, root *foundCert) {
	seen := map[*foundCert]bool{f: true}
	for current := f; len(chain) < maxChainLength; {
		var next *foundCert
		for _, ca := range a.issuers[current] {
			if !seen[ca] {
				next = ca
				break
			}
		}
		if next == nil {
			break
		}
		if slices.Contains(a.issuers[next], next) {
			return chain, next
		}
		seen[next] = true
		chain = append(chain, next)
		current = next
	}
	return chain, nil
}

// isLeaf tells server and client certificates from authorities. "openssl req -x509"
// marks self-signed server certificates as CAs, so those are told by their names.
func (a *assembler) isLeaf(f *foundCert) bool {
	if a.hasIssued[f] {
		return false
	}
	c := f.cert
	if !c.IsCA {
		// Version 1 has no CA flag. Old roots look like this.
		return c.Version >= 3 || !a.selfSigned(f) || hostLike(c.Subject.CommonName)
	}
	return a.selfSigned(f) && (len(c.DNSNames)+len(c.IPAddresses) > 0 || hostLike(c.Subject.CommonName))
}

func hostLike(name string) bool {
	return name == "localhost" || net.ParseIP(name) != nil ||
		(strings.Contains(name, ".") && !strings.ContainsAny(name, " @/"))
}

func (a *assembler) certificates() {
	var leaves []*foundCert
	chains := map[*foundCert][]*foundCert{} // with the root
	out := map[*foundCert]*Certificate{}
	for _, f := range a.all {
		intermediates, root := a.chain(f)
		out[f] = a.describe(f, intermediates, root)
		if root != nil {
			intermediates = append(intermediates, root)
		}
		chains[f] = intermediates
		if a.isLeaf(f) {
			leaves = append(leaves, f)
		} else if out[f].HasKey {
			out[f].Findings.add(CodeCAKey, Warning, "the private key of this certificate authority is among the files")
		}
	}
	groups := a.groupVersions(leaves)
	a.nameGroups(groups, out)
	a.checkSharedKeys(groups, out)
	a.checkIssuers(groups, out)
	a.checkWrongChains(leaves, chains, out)
	for _, group := range groups {
		for _, f := range group {
			c := out[f]
			if len(f.files) > 1 {
				c.Findings.add(CodeDuplicate, Info, "present in %d files", len(f.files))
			}
			if !c.HasKey {
				c.Findings.add(CodeNoKey, Warning, "no private key found; the certificate can only be monitored")
			}
			if f != group[0] {
				c.SupersededBy = group[0].fingerprint
				// An old version is of no concern once there is a newer one.
				for i := range c.Findings {
					if c.Findings[i].Severity == Warning || c.Findings[i].Code == CodeExpired {
						c.Findings[i].Severity = Info
					}
				}
				out[group[0]].Supersedes = append(out[group[0]].Supersedes, f.fingerprint)
			}
		}
		for _, f := range group {
			a.report.Certificates = append(a.report.Certificates, *out[f])
			delete(out, f)
		}
	}
	for _, f := range a.all {
		if c := out[f]; c != nil { // the leaves are gone
			c.SuggestedName = baseName(c)
			a.report.CAs = append(a.report.CAs, *c)
		}
	}
	// The newest version comes first within a name.
	slices.SortStableFunc(a.report.Certificates, func(x, y Certificate) int {
		return strings.Compare(x.SuggestedName, y.SuggestedName)
	})
	slices.SortStableFunc(a.report.CAs, func(x, y Certificate) int {
		return cmp.Or(strings.Compare(x.SuggestedName, y.SuggestedName), strings.Compare(x.Fingerprint, y.Fingerprint))
	})
}

// describe fills in what concerns one certificate by itself.
func (a *assembler) describe(f *foundCert, chain []*foundCert, root *foundCert) *Certificate {
	x := f.cert
	c := &Certificate{
		Names:              names(x),
		Subject:            clean(x.Subject.String()),
		Issuer:             clean(x.Issuer.String()),
		Serial:             x.SerialNumber.Text(16),
		Fingerprint:        f.fingerprint,
		NotBefore:          jsonTime(x.NotBefore),
		NotAfter:           jsonTime(x.NotAfter),
		IsCA:               x.IsCA,
		SignatureAlgorithm: x.SignatureAlgorithm.String(),
		Files:              f.files,
		cert:               x,
	}
	c.KeyType, c.KeyBits = describeKey(x.PublicKey)
	if key := a.keys[f.keyID]; key != nil {
		slices.Sort(key.files)
		key.files = slices.Compact(key.files)
		c.HasKey, c.KeyFiles, c.key = true, key.files, key.key
	}

	now := a.opts.Now
	switch {
	case now.After(x.NotAfter):
		c.Findings.add(CodeExpired, Error, "expired on %s", x.NotAfter.UTC().Format("2006-01-02"))
	case now.Before(x.NotBefore):
		c.Findings.add(CodeNotYetValid, Warning, "not valid before %s", x.NotBefore.UTC().Format("2006-01-02"))
	case x.NotAfter.Sub(now) < a.opts.ExpiresSoon:
		c.Findings.add(CodeExpiresSoon, Warning, "expires on %s", x.NotAfter.UTC().Format("2006-01-02"))
	}
	c.Findings.checkKey(c.KeyType, c.KeyBits)
	selfSigned := slices.Contains(a.issuers[f], f)
	// Nobody relies on the signature of a root.
	if !selfSigned && weakSignature(x.SignatureAlgorithm) {
		c.Findings.add(CodeWeakSignature, Warning, "signed with %s", x.SignatureAlgorithm)
	}

	for _, ca := range chain {
		c.chain = append(c.chain, ca.cert)
		c.Chain = append(c.Chain, ca.fingerprint)
		if now.After(ca.cert.NotAfter) {
			c.Findings.add(CodeExpiredChain, Warning, "the intermediate %q expired on %s", clean(ca.cert.Subject.String()), ca.cert.NotAfter.UTC().Format("2006-01-02"))
		}
	}
	switch {
	case selfSigned:
		c.ChainStatus = ChainSelfSigned
		if a.isLeaf(f) {
			c.Findings.add(CodeSelfSigned, Info, "self-signed")
		}
	case root != nil:
		c.ChainStatus = ChainComplete
	case len(chain) > 0:
		c.ChainStatus = ChainOpen
		last := chain[len(chain)-1].cert
		c.Findings.add(CodeIncompleteChain, Info, "the chain ends at %q; its issuer %q is not among the files, which is normal if that is a root", clean(last.Subject.String()), clean(last.Issuer.String()))
	default:
		c.ChainStatus = ChainMissing
		c.Findings.add(CodeIncompleteChain, Warning, "the issuer %q is not among the files", c.Issuer)
	}
	return c
}

// jsonTime converts to UTC. A time zone in a certificate can move the year out of the
// range that JSON encoding accepts.
func jsonTime(t time.Time) time.Time {
	t = t.UTC()
	if t.Year() > 9999 {
		return time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	}
	if t.Year() < 0 {
		return time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	return t
}

func (f *findings) checkKey(keyType string, bits int) {
	if (keyType == "RSA" && bits < 2048) || (keyType == "ECDSA" && bits < 256) {
		f.add(CodeWeakKey, Warning, "%s key with only %d bits", keyType, bits)
	}
	if keyType == "Ed25519" {
		f.add(CodeEd25519, Warning, "Ed25519 key: web browsers do not support it, and it cannot be delivered as a PFX file")
	}
}

func weakSignature(alg x509.SignatureAlgorithm) bool {
	switch alg {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	return false
}

func names(c *x509.Certificate) []string {
	out := []string{} // not null in JSON
	add := func(s string) {
		if s = clean(s); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, n := range c.DNSNames {
		add(strings.ToLower(n))
	}
	for _, ip := range c.IPAddresses {
		add(ip.String())
	}
	for _, n := range c.EmailAddresses {
		add(n)
	}
	for _, u := range c.URIs {
		add(u.String())
	}
	if len(out) == 0 {
		add(c.Subject.CommonName)
	}
	return out
}

// nameGroups gives every group its own name. When several want the same one, it goes to
// one that is valid, has its key and is not self-signed, then to the one that is valid longest. The others get
// part of their fingerprint.
func (a *assembler) nameGroups(groups [][]*foundCert, out map[*foundCert]*Certificate) {
	rank := func(f *foundCert) int {
		if v := a.version(f); v.state != validNow {
			return 2
		} else if !v.hasKey || selfSigned(f.cert) {
			return 1
		}
		return 0
	}
	slices.SortFunc(groups, func(x, y []*foundCert) int {
		return cmp.Or(cmp.Compare(rank(x[0]), rank(y[0])), y[0].cert.NotAfter.Compare(x[0].cert.NotAfter), strings.Compare(x[0].fingerprint, y[0].fingerprint))
	})
	used := map[string]bool{}
	for _, group := range groups {
		name := baseName(out[group[0]])
		if used[name] {
			name += "-" + group[0].fingerprint[:8]
		}
		if used[name] {
			name = group[0].fingerprint
		}
		used[name] = true
		for _, f := range group {
			out[f].SuggestedName = name
		}
	}
}

// baseName derives a name from the common name if there is one, or else the first name.
func baseName(c *Certificate) string {
	name := c.cert.Subject.CommonName
	if name == "" && len(c.Names) > 0 {
		name = c.Names[0]
	}
	name = strings.ToLower(clean(name))
	if rest, ok := strings.CutPrefix(name, "*."); ok {
		name = "wildcard." + rest
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_':
			b.WriteRune(r)
		case !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
		if b.Len() == 100 {
			break
		}
	}
	if name = strings.Trim(b.String(), ".-_"); name == "" {
		return "certificate-" + c.Fingerprint[:8]
	}
	return name
}

func (a *assembler) checkSharedKeys(groups [][]*foundCert, out map[*foundCert]*Certificate) {
	users := map[string]map[string]bool{} // key ID to suggested names
	for _, group := range groups {
		for _, f := range group {
			if users[f.keyID] == nil {
				users[f.keyID] = map[string]bool{}
			}
			users[f.keyID][out[f].SuggestedName] = true
		}
	}
	for _, group := range groups {
		for _, f := range group {
			if n := len(users[f.keyID]); n > 1 && f.keyID != "" {
				out[f].Findings.add(CodeSharedKey, Warning, "%d different certificates use the same private key", n)
			}
		}
	}
}

// checkWrongChains finds files in which a certificate comes with authorities that did
// not issue it.
func (a *assembler) checkWrongChains(leaves []*foundCert, chains map[*foundCert][]*foundCert, out map[*foundCert]*Certificate) {
	type fileContent struct {
		leaves []*foundCert
		needed map[*foundCert]bool
		cas    int
	}
	byFile := map[string]*fileContent{}
	isLeaf := map[*foundCert]bool{}
	for _, f := range leaves {
		isLeaf[f] = true
		for _, name := range f.files {
			if byFile[name] == nil {
				byFile[name] = &fileContent{needed: map[*foundCert]bool{}}
			}
			byFile[name].leaves = append(byFile[name].leaves, f)
			for _, ca := range chains[f] {
				byFile[name].needed[ca] = true
			}
		}
	}
	for _, f := range a.all {
		if isLeaf[f] {
			continue
		}
		for _, name := range f.files {
			if content := byFile[name]; content != nil && !content.needed[f] && !a.reissued(f, content.needed) {
				content.cas++
			}
		}
	}
	for _, f := range leaves {
		for _, name := range f.files {
			if n := byFile[name].cas; n > 0 {
				out[f].Findings.add(CodeWrongChain, Warning, "%s also contains %d CA certificate(s) that did not issue this certificate", clean(name), n)
			}
		}
	}
}

// reissued reports whether ca is another certificate for an authority in the set, such
// as a cross-signed root.
func (a *assembler) reissued(ca *foundCert, set map[*foundCert]bool) bool {
	for other := range set {
		if other.keyID != "" && other.keyID == ca.keyID && bytes.Equal(other.cert.RawSubject, ca.cert.RawSubject) {
			return true
		}
	}
	return false
}

func (a *assembler) orphanKeys() {
	used := map[string]bool{}
	for _, f := range a.all {
		used[f.keyID] = true
	}
	for id, f := range a.keys {
		if used[id] {
			continue
		}
		slices.Sort(f.files)
		f.files = slices.Compact(f.files)
		k := Key{KeyType: f.keyType, KeyBits: f.bits, Fingerprint: id, Files: f.files, key: f.key}
		k.Findings.add(CodeKeyWithoutCertificate, Warning, "no certificate found for this key")
		k.Findings.checkKey(k.KeyType, k.KeyBits)
		a.report.Keys = append(a.report.Keys, k)
	}
	slices.SortFunc(a.report.Keys, func(x, y Key) int {
		return cmp.Or(strings.Compare(x.Files[0], y.Files[0]), strings.Compare(x.Fingerprint, y.Fingerprint))
	})
}
