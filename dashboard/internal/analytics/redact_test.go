package analytics_test

import (
	"testing"

	"github.com/schmitzcode/network-monitoring/internal/analytics"
)

func TestRedactSensitiveQueryParams(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"/api/health", "/api/health"},
		{"/login?token=abc123", "/login?token=%5BREDACTED%5D"},
		{"/x?api_key=secret&page=1", "/x?api_key=%5BREDACTED%5D&page=1"},
		{"/x?password=abc&user=me", "/x?password=%5BREDACTED%5D&user=me"},
	}
	for _, c := range cases {
		got := analytics.RedactSensitiveQueryParams(c.in)
		if got != c.want {
			t.Fatalf("%q: got %q want %q", c.in, got, c.want)
		}
	}
}
