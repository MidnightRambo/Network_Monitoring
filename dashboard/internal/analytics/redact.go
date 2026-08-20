package analytics

import (
	"net/url"
	"strings"
)

var sensitiveQueryKeys = map[string]struct{}{
	"token":         {},
	"access_token":  {},
	"api_key":       {},
	"apikey":        {},
	"key":           {},
	"password":      {},
	"passwd":        {},
	"secret":        {},
	"authorization": {},
	"auth":          {},
	"session":       {},
	"csrf":          {},
}

// RedactSensitiveQueryParams replaces values for sensitive query parameter names.
func RedactSensitiveQueryParams(rawPath string) string {
	if rawPath == "" || !strings.Contains(rawPath, "?") {
		return rawPath
	}
	parts := strings.SplitN(rawPath, "?", 2)
	base, query := parts[0], parts[1]
	if query == "" {
		return rawPath
	}
	vals, err := url.ParseQuery(query)
	if err != nil {
		return rawPath
	}
	changed := false
	for key := range vals {
		if _, ok := sensitiveQueryKeys[strings.ToLower(key)]; ok {
			vals.Set(key, "[REDACTED]")
			changed = true
		}
	}
	if !changed {
		return rawPath
	}
	return base + "?" + vals.Encode()
}
