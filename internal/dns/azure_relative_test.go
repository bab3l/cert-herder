package dns

import "testing"

func Test_relativeRecordName(t *testing.T) {
	tests := []struct {
		fqdn, zone, want string
		wantErr          bool
	}{
		{"_acme-challenge.example.com", "example.com", "_acme-challenge", false},
		{"_acme-challenge.example.com.", "example.com", "_acme-challenge", false},
		{"_acme-challenge.example.com", "example.com.", "_acme-challenge", false},
		{"example.com", "example.com", "@", false},
		{"other.org", "example.com", "", true},
		{"", "example.com", "", true},
	}
	for _, tc := range tests {
		got, err := relativeRecordName(tc.fqdn, tc.zone)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("%q / %q: expected error", tc.fqdn, tc.zone)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("%q / %q: got %q err %v want %q", tc.fqdn, tc.zone, got, err, tc.want)
		}
	}
}
