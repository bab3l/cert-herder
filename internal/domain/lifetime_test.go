package domain

import "testing"

func TestProfile_shortestLifetime(t *testing.T) {
	for seconds, ok := range map[int]bool{1: false, 3599: false, 3600: true} {
		p := Profile{Name: "p", Usage: UsageServer, KeyType: "ec256", NamePatterns: []string{"a.test"}, LifetimeSeconds: &seconds}
		if err := p.Validate(); (err == nil) != ok {
			t.Errorf("%d seconds: %v", seconds, err)
		}
	}
}
