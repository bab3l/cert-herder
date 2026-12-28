package web

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
	"github.com/cert-herder/cert-herder/internal/apiauth"
	"github.com/cert-herder/cert-herder/internal/domain"
)

// object is an issuer, profile, zone, destination or consumer as the API sends it, which is without secrets.
type object map[string]any

// at returns the value at a path such as config.auth.method.
func (o object) at(path string) any {
	var v any = map[string]any(o)
	for part := range strings.SplitSeq(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[part]
	}
	return v
}

func (o object) text(path string) string {
	switch v := o.at(path).(type) {
	case nil:
		return ""
	case []any:
		out := make([]string, len(v))
		for i := range v {
			out[i] = fmt.Sprint(v[i])
		}
		return strings.Join(out, "\n")
	default:
		return fmt.Sprint(v)
	}
}

// put sets the value at a path.
func (o object) put(path string, value any) {
	m := map[string]any(o)
	parts := strings.Split(path, ".")
	for _, p := range parts[:len(parts)-1] {
		next, ok := m[p].(map[string]any)
		if !ok {
			next = map[string]any{}
			m[p] = next
		}
		m = next
	}
	m[parts[len(parts)-1]] = value
}

type fieldKind int

const (
	textField fieldKind = iota
	selectField
	boxField
	linesField // a list with one entry in each line
	areaField
	daysField
	secretField // never filled in
)

// field is one setting in a form. Its name is its path in the API's JSON.
type field struct {
	name, label, hint string
	kind              fieldKind
	options           []link
	required          bool
	standard          string // value in a new form
	group             string // heading before this field
}

type column struct {
	heading string
	value   func(object) string
	code    bool
}

// kind describes the pages of one kind of object.
type kind struct {
	path       string // in the API, and below /web in the browser
	title, one string
	intro      string
	name       string // the field with what people call it
	fields     []field
	columns    []column
	// fixed is sent with every new object, because there is no choice yet.
	fixed object
	// finish, if set, completes what is sent.
	finish func(in object, c *call)
	delete string // what to know before deleting one
	// variants are the types to choose from when creating one. Each has fields of its own.
	variants []variant
	typ      *variant // of the object shown, if there are variants
}

// variant is a type of object. Its value is the object's "type" in the API.
type variant struct {
	value, label, about string
	fields              []field
	finish              func(in object, c *call)
}

// as returns the kind for objects of one type. An unknown type has only the kind's own fields.
func (k *kind) as(typ string) *kind {
	for i := range k.variants {
		if v := &k.variants[i]; v.value == typ {
			out := *k
			out.fields, out.finish, out.fixed, out.typ = v.fields, v.finish, object{"type": v.value}, v
			return &out
		}
	}
	return k
}

func option(o object, f field) string {
	v := o.text(f.name)
	for _, l := range f.options {
		if l.Path == v {
			return l.Text
		}
	}
	return v
}

func shown(path string) func(object) string { return func(o object) string { return o.text(path) } }

// vaultSecret names the secret by the login method that it is for.
func vaultSecret(in object, _ *call) {
	secret := in.at("secret")
	delete(in, "secret")
	if secret == nil {
		return
	}
	name := domain.SecretVaultSecretID
	if in.text("config.auth.method") == "token" {
		name = domain.SecretVaultToken
	}
	in.put("secrets."+name, secret)
}

// issuerNameField has an example that fits the type.
func issuerNameField(example string) field {
	return field{name: "name", label: "Name", required: true, hint: "Letters, digits, dots, dashes and underscores, such as " + example + "."}
}

// vaultServer and vaultLogin are the same for destinations and Vault PKI issuers.
var (
	vaultServer = []field{
		{name: "config.address", label: "Address", required: true, hint: "Such as https://vault.example.com:8200."},
		{name: "config.namespace", label: "Namespace", hint: "Optional. Only for Vault Enterprise and OpenBao."},
		{name: "config.ca_pem", label: "CA certificate", kind: areaField, hint: "Optional, as PEM text. Needed if a private CA signed the server's certificate."},
	}
	vaultLogin = []field{
		{name: "config.auth.method", label: "Login method", kind: selectField, group: "Login", options: []link{
			{"approle", "AppRole"}, {"token", "Fixed token (only for tests)"},
		}},
		{name: "config.auth.role_id", label: "Role ID", hint: "For AppRole."},
		{name: "config.auth.mount", label: "AppRole mount", hint: "Optional. Only if it is not approle."},
		{name: "secret", label: "Secret ID or token", kind: secretField,
			hint: "The secret ID for AppRole, or the token. Enter it again when you change the address, the namespace or the login."},
	}
)

var (
	usage = field{name: "usage", label: "Used for", kind: selectField, hint: "Servers are websites and APIs. A client certificate identifies a program to a server " +
		"(mutual TLS), such as a monitoring check. Only your own CAs issue client certificates, public (ACME) CAs do not. " +
		"For monitoring checks, choose Clients only, a lifetime of 90 days, and renewal 30 days before expiry.", options: []link{
		{"server", "Servers"}, {"client", "Clients (mutual TLS)"}, {"both", "Servers and clients"},
	}}
	keyType = field{name: "key_type", label: "Type of new private keys", kind: selectField, options: []link{
		{"ec256", "ECDSA P-256 (recommended)"}, {"ec384", "ECDSA P-384"}, {"rsa2048", "RSA 2048 (for old clients)"},
	}}
)

var inventoryKinds = []*kind{
	{
		path: "issuers", title: "Issuers", one: "issuer", name: "name",
		intro:  "An issuer is a certificate authority (CA): a public one that supports ACME, with your account there, or a CA of your own.",
		fields: []field{issuerNameField("letsencrypt")},
		variants: []variant{
			{
				value: "acme", label: "ACME CA", about: "A public CA such as Let's Encrypt, or any other CA that supports ACME. For server certificates of domains that you own.",
				fields: []field{
					issuerNameField("letsencrypt"),
					{name: "config.directory_url", label: "Directory address", required: true, standard: "https://acme-v02.api.letsencrypt.org/directory",
						hint: "The CA's documentation has it. The address shown first is that of Let's Encrypt."},
					{name: "config.contact_email", label: "Contact address", hint: "Optional. The CA may write to it about problems."},
					{name: "config.eab_key_id", label: "Account key ID", group: "Account at the CA",
						hint: "Only for CAs that need an existing account, which they call external account binding (EAB)."},
					{name: "secrets.eab_hmac", label: "Account key (HMAC)", kind: secretField,
						hint: "Belongs to the key ID. Enter it again when you change the directory address."},
				},
				finish: func(in object, _ *call) {
					if in.text("config.eab_key_id") == "" && in.at("secrets.eab_hmac") == nil {
						in.put("secrets.eab_hmac", nil) // both or none
					}
				},
			},
			{
				value: "vault_pki", label: "Vault PKI",
				about: "Your own CA in HashiCorp Vault or OpenBao (the PKI secrets engine). For internal server certificates and client certificates.",
				fields: slices.Concat([]field{issuerNameField("vault-servers")}, vaultServer, vaultLogin, []field{
					{name: "config.mount", label: "PKI mount", required: true, standard: "pki", group: "Signing", hint: "The path of the PKI secrets engine in Vault."},
					{name: "config.role", label: "Role", required: true,
						hint: "The role that signs. Set use_csr_common_name and use_csr_sans to false on it, and use one issuer for each role."},
				}),
				finish: vaultSecret,
			},
			{
				value: "builtin", label: "Built-in CA",
				about: "A CA of your own that cert-herder runs itself. For internal server certificates and client certificates.",
				fields: []field{
					issuerNameField("home-ca"),
					{name: "config.crl_base_url", label: "Address for revocation lists",
						hint: "Optional, such as http://certs.home.example.com. Without it the public address of this service is used. Plain http:// is right for revocation lists."},
				},
			},
		},
		columns: []column{
			{"Type", func(o object) string { return typeName(o.text("type")) }, false},
			{"Address", func(o object) string { return cmp.Or(o.text("config.directory_url"), o.text("config.address")) }, true},
		},
		delete: "Certificates that were issued stay as they are. A built-in CA can be deleted only once it has no CAs.",
	},
	{
		path: "profiles", title: "Profiles", one: "profile", name: "name",
		intro: "A profile is a set of rules that certificates can share: the type of key, which names are permitted, and when to renew.",
		fields: []field{
			{name: "name", label: "Name", required: true, hint: "Letters, digits, dots, dashes and underscores."},
			usage, keyType,
			{name: "name_patterns", label: "Permitted names", kind: linesField, required: true, standard: "**",
				hint: "One in each line. * stands for a part of one label, as in *.example.com, and ** for anything."},
			{name: "renewal_lead_seconds", label: "Renew this many days before expiry", kind: daysField,
				hint: "Leave it empty to follow the CA's advice, or else to renew after two thirds of the lifetime, but at most 30 days before expiry."},
			{name: "lifetime_seconds", label: "Lifetime in days", kind: daysField, hint: "Optional. How long certificates from your own CAs are valid, such as 90; without it the CA decides. " +
				"A CA can give a shorter time than asked for. Public (ACME) CAs always decide themselves."},
			{name: "reuse_key", label: "Keep the private key when renewing", kind: boxField, hint: "Only for systems that pin the key. A new key each time is safer."},
		},
		columns: []column{
			{"Used for", func(o object) string { return option(o, usage) }, false},
			{"Key", func(o object) string { return option(o, keyType) }, false},
			{"Permitted names", func(o object) string { return strings.ReplaceAll(o.text("name_patterns"), "\n", ", ") }, true},
		},
	},
	{
		path: "dns-zones", title: "DNS zones", one: "DNS zone", name: "domain",
		intro: "To prove that you own a domain, cert-herder writes a DNS record into its zone in Amazon Route 53.",
		fixed: object{"provider": domain.ZoneRoute53},
		fields: []field{
			{name: "domain", label: "Domain", required: true, hint: "Such as example.com. It covers all names below it."},
			{name: "hosted_zone_id", label: "Hosted zone ID", required: true, hint: "From the Route 53 console, such as Z0123456789ABC."},
			{name: "role_arn", label: "IAM role", hint: "Optional. The ARN of a role that may change the zone. Without it, cert-herder uses its own AWS identity."},
			{name: "region", label: "AWS region", hint: "Optional, such as eu-west-1. Used to assume the role."},
		},
		columns: []column{{"Hosted zone", shown("hosted_zone_id"), true}, {"IAM role", shown("role_arn"), true}},
		delete:  "Certificates with names in this zone cannot be renewed by a DNS record any more. The zone itself stays in Route 53.",
	},
	{
		path: "destinations", title: "Destinations", one: "destination", name: "name",
		intro: "A destination receives certificates with their private keys: a key-value store (version 2) in HashiCorp Vault or OpenBao.",
		fixed: object{"type": string(domain.DestinationVaultKV)},
		fields: slices.Concat([]field{
			{name: "name", label: "Name", required: true, hint: "Letters, digits, dots, dashes and underscores."},
			vaultServer[0],
			{name: "config.mount", label: "Mount", required: true, standard: "secret", hint: "The path of the key-value store in Vault."},
			{name: "config.path_template", label: "Path for each certificate", required: true, standard: "certificates/{name}",
				hint: "Below the mount. {name}, {consumer}, {tenant} and {certificate_id} are filled in."},
		}, vaultServer[1:], vaultLogin),
		columns: []column{{"Address", shown("config.address"), true}, {"Path", func(o object) string { return o.text("config.mount") + "/" + o.text("config.path_template") }, true}},
		finish:  vaultSecret,
		delete:  "What was delivered stays there.",
	},
}

// issuerTypeNames are what the pages call the types of issuers.
var issuerTypeNames = map[string]string{"acme": "ACME CA", "vault_pki": "Vault PKI", "builtin": "Built-in CA"}

// typeName names the type of an issuer.
func typeName(typ string) string { return cmp.Or(issuerTypeNames[typ], typ) }

type inventoryList struct {
	page
	*kind
	items    []object
	mayWrite bool
}

type inventoryForm struct {
	page
	form
	*kind
	item       object // nil for a new one
	mayWrite   bool
	loginError string
	cas        *caList // of a built-in issuer
}

func (k *kind) base() string         { return "/web/" + k.path }
func (k *kind) of(o object) string   { return k.base() + "/" + o.text("id") }
func (k *kind) call(o object) string { return "/" + k.path + "/" + o.text("id") }

func (k *kind) routes() []route {
	base := k.base()
	list := []route{
		{"GET", base, apiauth.InventoryRead, k.listPage},
		{"POST", base, apiauth.InventoryWrite, k.create},
		{"GET", base + "/new", apiauth.InventoryWrite, k.newPage},
		{"GET", base + "/{id}", apiauth.InventoryRead, k.editPage},
		{"POST", base + "/{id}", apiauth.InventoryWrite, k.update},
		{"GET", base + "/{id}/delete", apiauth.InventoryWrite, k.deletePage},
		{"POST", base + "/{id}/delete", apiauth.InventoryWrite, k.remove},
	}
	if k.path == "destinations" {
		list = append(list, route{"POST", base + "/{id}/retry", apiauth.InventoryWrite, k.retry})
	}
	return list
}

func (k *kind) find(c *call) (object, error) {
	id, err := c.id("id")
	if err != nil {
		return nil, err
	}
	return get[object](c, "/"+k.path+"/"+id)
}

func (k *kind) listPage(c *call) error {
	items, err := get[[]object](c, "/"+k.path)
	if err != nil {
		return err
	}
	return c.render(http.StatusOK, inventoryListView(inventoryList{c.page(k.title, k.base()), k, items, c.may(apiauth.InventoryWrite)}))
}

func (k *kind) form(c *call, status int, item object, f form) error {
	v := inventoryForm{form: f, kind: k, item: item, mayWrite: c.may(apiauth.InventoryWrite)}
	title := "New " + k.one
	if item != nil {
		title, v.loginError = item.text(k.name), sentence(item.text("login_error"))
		if item.text("type") == string(domain.IssuerBuiltin) {
			var err error
			if v.cas, err = c.authorities(item.text("id")); err != nil {
				return err
			}
		}
	}
	v.page = c.page(title, k.base())
	return c.render(status, inventoryFormView(v))
}

func (k *kind) newPage(c *call) error {
	if len(k.variants) > 0 {
		if k = k.as(c.URL.Query().Get("type")); k.typ == nil {
			return c.render(http.StatusOK, chooseTypeView(c.page("New "+k.one, k.base()), k))
		}
	}
	v := map[string][]string{}
	for _, f := range k.fields {
		v[f.name] = []string{f.standard}
	}
	return k.form(c, http.StatusOK, nil, form{v: v})
}

func (k *kind) editPage(c *call) error {
	item, err := k.find(c)
	if err != nil {
		return err
	}
	k = k.as(item.text("type"))
	return k.form(c, http.StatusOK, item, form{v: k.values(item)})
}

// values fills the form with what is stored.
func (k *kind) values(item object) map[string][]string {
	v := map[string][]string{"revision": {revisionOf(item)}}
	for _, f := range k.fields {
		text := item.text(f.name)
		switch f.kind {
		case secretField:
			continue
		case boxField:
			if text != "true" {
				text = ""
			}
		case daysField:
			if n, ok := item.at(f.name).(float64); ok {
				seconds := int(n)
				text = toDays(&seconds)
			}
		}
		v[f.name] = []string{text}
	}
	return v
}

func revisionOf(o object) string {
	n, _ := o["revision"].(float64)
	return strconv.FormatFloat(n, 'f', 0, 64)
}

// input reads the form into what the API expects.
func (k *kind) input(c *call) (object, error) {
	in := object{}
	for _, f := range k.fields {
		text := strings.TrimSpace(c.PostFormValue(f.name))
		switch f.kind {
		case boxField:
			in.put(f.name, text != "")
		case linesField:
			in.put(f.name, append([]string{}, splitWords(text)...))
		case daysField:
			seconds, err := fromDays(text)
			if err != nil {
				return nil, err
			}
			in.put(f.name, seconds)
		case secretField:
			if text != "" { // otherwise the stored one is kept
				in.put(f.name, text)
			}
		default:
			in.put(f.name, text)
		}
	}
	if k.finish != nil {
		k.finish(in, c)
	}
	return in, nil
}

// refused shows the form again with what was sent, except for secrets.
func (k *kind) refused(c *call, item object, err error) error {
	e := c.explain(err)
	v := map[string][]string{"revision": c.PostForm["revision"]}
	var settings []setting
	again := ""
	for _, f := range k.fields {
		if f.kind != secretField {
			v[f.name] = c.PostForm[f.name]
			settings = append(settings, setting{f.name, f.label, f.show()})
		} else if c.PostFormValue(f.name) != "" {
			again = " Enter the secret again too: it is not sent back to the browser."
		}
	}
	shown := form{v: v, Error: e.Message}
	if outdated(err) {
		if item, err = k.find(c); err != nil { // as it is now
			return err
		}
		shown = conflict(settings, k.values(item), v)
		if len(shown.changes) == 0 && again == "" { // as after a double click
			return c.done(k.of(item), "saved")
		}
		if again != "" {
			shown.Error += " The stored secret may have changed too, which is not shown."
		}
	}
	shown.Error += again
	return k.form(c, e.Status, item, shown)
}

func (f field) show() func([]string) string {
	switch f.kind {
	case selectField:
		return showChoice(f.options)
	case boxField:
		return showBox
	case linesField:
		return showLines
	case areaField:
		return showPEM
	}
	return showText
}

func (k *kind) create(c *call) error {
	if len(k.variants) > 0 {
		if k = k.as(c.PostFormValue("type")); k.typ == nil {
			return domain.InvalidError("Choose the type of " + k.one + ".")
		}
	}
	var created object
	in, err := k.input(c)
	if err == nil {
		for name, v := range k.fixed {
			in[name] = v
		}
		err = c.api(http.MethodPost, "/"+k.path, in, &created)
	}
	if err != nil {
		return k.refused(c, nil, err)
	}
	if created.text("type") == string(domain.IssuerBuiltin) {
		return c.done(k.of(created), "created") // where its CA is added next
	}
	return c.done(k.base(), "created")
}

func (k *kind) update(c *call) error {
	item, err := k.find(c)
	if err != nil {
		return err
	}
	k = k.as(item.text("type"))
	in, err := k.input(c)
	if err == nil {
		in["revision"] = c.revision()
		err = c.api(http.MethodPatch, k.call(item), in, nil)
	}
	if err != nil {
		return k.refused(c, item, err)
	}
	return c.done(k.of(item), "saved")
}

func (k *kind) deletion(item object) confirmation {
	q := confirmation{
		Title: "Delete the " + k.one + " " + item.text(k.name) + "?", Action: k.of(item) + "/delete", Button: "Delete " + k.one, Cancel: k.of(item),
		Text: []string{"This cannot be undone."},
	}
	if k.delete != "" {
		q.Text = append(q.Text, k.delete)
	}
	return q
}

func (k *kind) deletePage(c *call) error {
	item, err := k.find(c)
	if err != nil {
		return err
	}
	return c.confirm(http.StatusOK, k.base(), k.deletion(item))
}

func (k *kind) remove(c *call) error {
	item, err := k.find(c)
	if err != nil {
		return err
	}
	if err := c.api(http.MethodDelete, k.call(item)+forceQuery(c), nil, nil); err != nil {
		q := k.deletion(item)
		var known *apierr.Error
		if errors.As(err, &known) {
			if text, _, ok := strings.Cut(known.Message, ". Repeat with ?force=true"); ok {
				_, lost, _ := strings.Cut(text, ": ")
				q.Text, q.Force, q.Error = append(q.Text, sentence(lost)), "Delete it anyway", "It is still of use. Read what would be lost, and tick the box."
				return c.confirm(known.Status, k.base(), q)
			}
		}
		e := c.explain(err)
		q.Error = e.Message
		return c.confirm(e.Status, k.base(), q)
	}
	return c.done(k.base(), "deleted")
}

// retry saves a destination as it is. A new revision makes the delivery service log in again at once.
func (k *kind) retry(c *call) error {
	item, err := k.find(c)
	if err != nil {
		return err
	}
	if err := c.api(http.MethodPatch, k.call(item), json.RawMessage("{}"), nil); err != nil {
		return err
	}
	return c.done(k.of(item), "retry")
}
