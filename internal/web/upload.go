package web

import (
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/cert-herder/cert-herder/internal/domain"
)

type uploadForm struct {
	page
	form
	choices
	cert   *certificate  // that gets a new version; nil to import
	result *importResult // of an import
}

// importResult is what the pages use of the API's answer to an import.
type importResult struct {
	DryRun       bool `json:"dry_run"`
	Certificates []struct {
		Action        string    `json:"action"`
		Reason        string    `json:"reason"`
		Message       string    `json:"message"`
		Name          string    `json:"name"`
		CertificateID string    `json:"certificate_id"`
		SuggestedName string    `json:"suggested_name"`
		Subject       string    `json:"subject"`
		NotAfter      time.Time `json:"not_after"`
		HasKey        bool      `json:"has_key"`
		Findings      []finding `json:"findings"`
	} `json:"certificates"`
	Keys []struct {
		Files []string `json:"files"`
	} `json:"keys"`
	Files []struct {
		Path     string    `json:"path"`
		Findings []finding `json:"findings"`
	} `json:"files"`
	Findings []finding `json:"findings"`
}

type finding struct {
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

func (f finding) level() level {
	return map[string]level{"error": bad, "warning": warning}[f.Severity]
}

func actionText(action string, dry bool) (string, level) {
	switch action {
	case "created":
		if dry {
			return "Would be created", neutral
		}
		return "Created", good
	case "new_version":
		if dry {
			return "Would become a new version", neutral
		}
		return "New version stored", good
	case "present":
		return "Already stored", neutral
	}
	return "Skipped", warning
}

type file struct {
	Name    string `json:"name"`
	Content []byte `json:"content"`
}

// files returns what was uploaded or pasted. Browsers send a field without a choice as a file without a name.
func (c *call) files() ([]file, error) {
	var out []file
	if c.MultipartForm != nil {
		for _, header := range c.MultipartForm.File["files"] {
			if header.Filename == "" {
				continue
			}
			f, err := header.Open()
			if err != nil {
				return nil, err
			}
			b, err := io.ReadAll(f)
			_ = f.Close()
			if err != nil {
				return nil, err
			}
			out = append(out, file{header.Filename, b})
		}
	}
	if text := strings.TrimSpace(c.PostFormValue("pem")); text != "" {
		out = append(out, file{"pasted.pem", []byte(text)})
	}
	if len(out) == 0 {
		return nil, domain.InvalidError("Choose at least one file, or paste the certificate as PEM text.")
	}
	return out, nil
}

// uploadInput is what importing and uploading have in common.
func (c *call) uploadInput() (map[string]any, error) {
	files, err := c.files()
	if err != nil {
		return nil, err
	}
	in := map[string]any{"files": files}
	if p := c.PostFormValue("password"); p != "" {
		in["passwords"] = []string{p}
	}
	if c.PostFormValue("key_exposed") != "" {
		in["key_exposed"] = true
	}
	return in, nil
}

// kept returns what to show again after an error: never a password or a private key.
func (c *call) kept(message string) form {
	v := map[string][]string{}
	for _, name := range []string{"name", "profile_id", "consumer_id", "destination_ids", "key_exposed", "dry_run", "force"} {
		v[name] = c.PostForm[name]
	}
	return form{v: v, Error: message}
}

func (c *call) importForm(status int, f form, result *importResult) error {
	ch, err := c.choices()
	if err != nil {
		return err
	}
	return c.render(status, importView(uploadForm{page: c.page("Import certificates", "/"), form: f, choices: ch, result: result}))
}

func importPage(c *call) error { return c.importForm(http.StatusOK, form{}, nil) }

func importFiles(c *call) error {
	var result importResult
	in, err := c.uploadInput()
	if err == nil {
		in["name"], in["dry_run"] = strings.TrimSpace(c.PostFormValue("name")), c.PostFormValue("dry_run") != ""
		in["profile_id"], in["consumer_id"] = orNil(c.PostFormValue("profile_id")), orNil(c.PostFormValue("consumer_id"))
		in["destination_ids"] = append([]string{}, c.PostForm["destination_ids"]...)
		err = c.api(http.MethodPost, "/certificates/import", in, &result)
	}
	if err != nil {
		e := c.explain(err)
		return c.importForm(e.Status, c.kept(e.Message), nil)
	}
	return c.importForm(http.StatusOK, c.kept(""), &result)
}

func (c *call) uploadForm(status int, cert *certificate, f form) error {
	return c.render(status, uploadView(uploadForm{page: c.page("Upload a version of "+cert.Name, "/"), form: f, cert: cert}))
}

func uploadPage(c *call) error {
	cert, err := c.certificate()
	if err != nil {
		return err
	}
	return c.uploadForm(http.StatusOK, cert, form{})
}

func uploadVersion(c *call) error {
	cert, err := c.certificate()
	if err != nil {
		return err
	}
	before, err := get[[]version](c, "/certificates/"+cert.ID+"/versions")
	if err != nil {
		return err
	}
	var stored version
	in, err := c.uploadInput()
	if err == nil {
		in["force"] = c.PostFormValue("force") != ""
		err = c.api(http.MethodPost, "/certificates/"+cert.ID+"/versions", in, &stored)
	}
	if err != nil {
		e := c.explain(err)
		return c.uploadForm(e.Status, cert, c.kept(e.Message))
	}
	if len(before) > 0 && before[0].ID == stored.ID {
		return c.done(cert.path(), "uploaded-present")
	}
	return c.done(cert.path(), "uploaded")
}
