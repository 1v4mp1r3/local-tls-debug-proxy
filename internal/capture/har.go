package capture

import (
	"encoding/json"
	"os"
	"time"
)

type harFile struct {
	Log harLog `json:"log"`
}

type harLog struct {
	Version string     `json:"version"`
	Creator harCreator `json:"creator"`
	Entries []harEntry `json:"entries"`
}

type harCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type harEntry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Time            int64       `json:"time"`
	Request         harRequest  `json:"request"`
	Response        harResponse `json:"response"`
}

type harRequest struct {
	Method      string      `json:"method"`
	URL         string      `json:"url"`
	HTTPVersion string      `json:"httpVersion"`
	Headers     []harHeader `json:"headers"`
	QueryString []harHeader `json:"queryString"`
	PostData    *harPost    `json:"postData,omitempty"`
	HeadersSize int         `json:"headersSize"`
	BodySize    int64       `json:"bodySize"`
}

type harResponse struct {
	Status      int         `json:"status"`
	StatusText  string      `json:"statusText"`
	HTTPVersion string      `json:"httpVersion"`
	Headers     []harHeader `json:"headers"`
	Content     harContent  `json:"content"`
	HeadersSize int         `json:"headersSize"`
	BodySize    int64       `json:"bodySize"`
}

type harHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harPost struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
}

type harContent struct {
	Size     int64  `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
}

func WriteHAR(path string, records []Record) error {
	har := harFile{
		Log: harLog{
			Version: "1.2",
			Creator: harCreator{
				Name:    "tlsdbg",
				Version: "0.1.0",
			},
		},
	}
	for _, record := range records {
		entry := harEntry{
			StartedDateTime: record.StartedAt.UTC().Format(time.RFC3339Nano),
			Time:            record.DurationMS,
			Request: harRequest{
				Method:      record.Method,
				URL:         record.URL,
				HTTPVersion: "HTTP/1.1",
				Headers:     flatten(record.Request.Headers),
				QueryString: []harHeader{},
				PostData: &harPost{
					MimeType: firstHeader(record.Request.Headers, "Content-Type"),
					Text:     record.Request.Body,
				},
				HeadersSize: -1,
				BodySize:    record.Request.Bytes,
			},
			Response: harResponse{
				Status:      record.StatusCode,
				StatusText:  "",
				HTTPVersion: "HTTP/1.1",
				Headers:     flatten(record.Response.Headers),
				Content: harContent{
					Size:     record.Response.Bytes,
					MimeType: firstHeader(record.Response.Headers, "Content-Type"),
					Text:     record.Response.Body,
				},
				HeadersSize: -1,
				BodySize:    record.Response.Bytes,
			},
		}
		if record.Request.Body == "" {
			entry.Request.PostData = nil
		}
		har.Log.Entries = append(har.Log.Entries, entry)
	}

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(har)
}

func flatten(headers map[string][]string) []harHeader {
	out := make([]harHeader, 0, len(headers))
	for key, values := range headers {
		for _, value := range values {
			out = append(out, harHeader{Name: key, Value: value})
		}
	}
	return out
}

func firstHeader(headers map[string][]string, name string) string {
	for key, values := range headers {
		if key == name && len(values) > 0 {
			return values[0]
		}
	}
	return ""
}
