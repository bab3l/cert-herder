package web

import (
	"net/http"
	"strconv"
)

// The downloads of a private key together with its certificate. Both go through the API's own routes, which
// record them first.

func versionPath(cert *certificate, v *version) string {
	return "/certificates/" + cert.ID + "/versions/" + v.ID
}

// keyVersion is pathVersion for a version whose private key is stored.
func (c *call) keyVersion() (*certificate, *version, error) {
	cert, v, err := c.pathVersion()
	if err == nil && !v.HasPrivateKey {
		err = noPrivateKey
	}
	return cert, v, err
}

// keyDownload asks before a file with the private key in it is given out.
func keyDownload(cert *certificate, v *version, part, what, how string) confirmation {
	return confirmation{
		Title:  "Download " + what + " of " + cert.Name + "?",
		Action: cert.path() + "/versions/" + v.ID + "/" + part, Button: "Download " + what, Cancel: cert.path(),
		Text: []string{
			"This is version " + strconv.FormatInt(v.Sequence, 10) + ": " + how + " Whoever can open it can pose as this service until " +
				formatTime(v.NotAfter) + ".",
			"The download is recorded in the audit log with your name.",
		},
		Tick: "I need the key and will keep it safe",
	}
}

const confirmDownload = "Tick the box to confirm the download."

func bundleQuestion(cert *certificate, v *version) confirmation {
	return keyDownload(cert, v, "bundle", "the PEM bundle", "one text file with the certificate, its chain and the private key, unencrypted.")
}

func bundlePage(c *call) error {
	cert, v, err := c.keyVersion()
	if err != nil {
		return err
	}
	return c.confirm(http.StatusOK, "/", bundleQuestion(cert, v))
}

func downloadBundle(c *call) error {
	cert, v, err := c.keyVersion()
	if err != nil {
		return err
	}
	if c.PostFormValue("confirm") == "" {
		q := bundleQuestion(cert, v)
		q.Error = confirmDownload
		return c.confirm(http.StatusBadRequest, "/", q)
	}
	var file []byte
	if err := c.api(http.MethodGet, versionPath(cert, v)+"/bundle.pem?key=true", nil, &file); err != nil {
		return err
	}
	return c.attachment(cert.Name+"-"+strconv.FormatInt(v.Sequence, 10)+"-bundle.pem", file)
}

func pfxQuestion(cert *certificate, v *version, format string) confirmation {
	q := keyDownload(cert, v, "pfx", "a PFX file", "the certificate, its chain and the private key, protected only by the password that you choose here.")
	q.Fields = pfxFields(format)
	return q
}

func pfxPage(c *call) error {
	cert, v, err := c.keyVersion()
	if err != nil {
		return err
	}
	return c.confirm(http.StatusOK, "/", pfxQuestion(cert, v, "modern"))
}

// downloadPFX never sends the password back, not even when something else was wrong.
func downloadPFX(c *call) error {
	cert, v, err := c.keyVersion()
	if err != nil {
		return err
	}
	password, format := c.PostFormValue("password"), c.PostFormValue("format")
	refuse := func(status int, message string) error {
		q := pfxQuestion(cert, v, format)
		q.Error = message
		return c.confirm(status, "/", q)
	}
	switch {
	case c.PostFormValue("confirm") == "":
		return refuse(http.StatusBadRequest, confirmDownload)
	case password != c.PostFormValue("password_again"):
		return refuse(http.StatusBadRequest, "The two passwords are not the same.")
	}
	var file []byte
	if err := c.api(http.MethodPost, versionPath(cert, v)+"/pfx", map[string]string{"password": password, "format": format}, &file); err != nil {
		e := c.explain(err)
		return refuse(e.Status, e.Message)
	}
	return c.file(cert.Name+"-"+strconv.FormatInt(v.Sequence, 10)+".pfx", "application/x-pkcs12", file)
}
