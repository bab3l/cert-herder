package domain

import "testing"

func TestWithoutDetails_unmarked(t *testing.T) {
	const failed = "a connection failed; an administrator can see why"
	for in, want := range map[string]string{
		"": "",
		`acme: Get "https://10.0.0.1/dir": dial tcp 10.0.0.1:443: connect: connection refused`:                 failed,
		"get directory at 'https://a.test': 500 ::GET :: https://a.test :: invalid character '<' :: <p>secret": failed,
		"server did not respond with a proper nonce header":                                                    failed,
		`Post "https://a.test": EOF`: failed,
		"Vault refused the login":    "Vault refused the login",
		"a.test: the CA rejected the challenge: acme: error: 400 :: urn:ietf:params:acme:error:connection :: dial tcp 192.0.2.1:80: timeout": "a.test: the CA rejected the challenge: acme: error: 400 :: urn:ietf:params:acme:error:connection :: dial tcp 192.0.2.1:80: timeout",
		"not reached\nDetails: dial tcp": "not reached",
	} {
		if got := WithoutDetails(in); got != want {
			t.Errorf("%s: got %q", in, got)
		}
	}
}
