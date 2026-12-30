package auth

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
)

var errNoUsers = errors.New("no users")

// LoadBcryptUsers reads username:bcrypt_hash lines from a file (same format as CERT_HERDER_BASIC_USERS_FILE).
func LoadBcryptUsers(path string) (map[string]string, error) {
	if path == "" {
		return nil, fmt.Errorf("CERT_HERDER_BASIC_USERS_FILE is required for basic auth")
	}
	f, err := os.Open(path) // #nosec G304 -- path from CERT_HERDER_BASIC_USERS_FILE (operator-controlled)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	out := make(map[string]string)
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid line in users file (expected username:bcrypt_hash)")
		}
		out[parts[0]] = parts[1]
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w in %s", errNoUsers, path)
	}
	return out, nil
}
