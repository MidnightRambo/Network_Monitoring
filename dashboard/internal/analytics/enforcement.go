package analytics

import "time"

func FormatEnforcementLabel(mode string) string {
	switch mode {
	case "active":
		return "CrowdSec Enforcement: Active"
	default:
		return "CrowdSec Enforcement: Detection only"
	}
}

type RequestListItem struct {
	ID          int64     `json:"id"`
	TS          time.Time `json:"ts"`
	ClientIP    string    `json:"client_ip"`
	Host        string    `json:"host"`
	Path        string    `json:"path"`
	Method      string    `json:"method"`
	Status      int       `json:"status"`
	StatusClass string    `json:"status_class"`
	Suspicious  bool      `json:"suspicious"`
	DurationMS  *int64    `json:"duration_ms,omitempty"`
}

type RequestListResponse struct {
	Total    int               `json:"total"`
	Page     int               `json:"page"`
	Limit    int               `json:"limit"`
	Requests []RequestListItem `json:"requests"`
}
