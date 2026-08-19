package logs

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type Entry struct {
	ClientHost            string
	ClientPort            string
	DownstreamStatus      int
	RequestHost           string
	RequestMethod         string
	RequestPath           string
	RequestScheme         string
	StartUTC              time.Time
	DurationMicros        int64
	RawClientAddr         string
}

type rawTraefikLog struct {
	ClientAddr       string `json:"ClientAddr"`
	ClientHost       string `json:"ClientHost"`
	ClientPort       string `json:"ClientPort"`
	DownstreamStatus int    `json:"DownstreamStatus"`
	RequestHost      string `json:"RequestHost"`
	RequestMethod    string `json:"RequestMethod"`
	RequestPath      string `json:"RequestPath"`
	RequestScheme    string `json:"RequestScheme"`
	StartUTC         string `json:"StartUTC"`
	Duration         int64  `json:"Duration"`
}

func ParseLine(line string) (*Entry, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, nil
	}

	var raw rawTraefikLog
	if err := json.Unmarshal([]byte(line), &raw); err != nil {
		return nil, fmt.Errorf("invalid json: %w", err)
	}

	ts, err := time.Parse(time.RFC3339, raw.StartUTC)
	if err != nil {
		return nil, fmt.Errorf("invalid StartUTC: %w", err)
	}

	host := raw.ClientHost
	if host == "" && raw.ClientAddr != "" {
		host = strings.Split(raw.ClientAddr, ":")[0]
	}

	return &Entry{
		ClientHost:       host,
		ClientPort:       raw.ClientPort,
		DownstreamStatus: raw.DownstreamStatus,
		RequestHost:      raw.RequestHost,
		RequestMethod:    raw.RequestMethod,
		RequestPath:      raw.RequestPath,
		RequestScheme:    raw.RequestScheme,
		StartUTC:         ts.UTC(),
		DurationMicros:   raw.Duration,
		RawClientAddr:    raw.ClientAddr,
	}, nil
}

func StatusClass(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "2xx"
	case status >= 300 && status < 400:
		return "3xx"
	case status >= 400 && status < 500:
		return "4xx"
	case status >= 500:
		return "5xx"
	default:
		return "other"
	}
}
