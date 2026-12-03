package wordpressorg_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hunt0x110/rpscan/internal/providers/wordpressorg"
)

type fakeDoer struct {
	url  string
	body string
}

func (f *fakeDoer) Do(req *http.Request) (*http.Response, error) {
	f.url = req.URL.String()
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(f.body)),
		Header:     make(http.Header),
	}, nil
}

func TestInfoURLEncodesQuery(t *testing.T) {
	client := &wordpressorg.Client{BaseURL: "https://api.wordpress.org/plugins/info/1.2/"}
	raw, err := client.InfoURL("demo-plugin")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("action") != "plugin_information" || u.Query().Get("request[slug]") != "demo-plugin" {
		t.Fatalf("query = %s", u.RawQuery)
	}
	if !strings.Contains(u.RawQuery, "request%5Bslug%5D") {
		t.Fatalf("query was not URL encoded: %s", u.RawQuery)
	}
}

func TestPluginInfoReturnsMetadataOnly(t *testing.T) {
	doer := &fakeDoer{body: `{"name":"Demo Plugin","version":"2.0.0","last_updated":"2026-01-01","active_installs":12}`}
	client := &wordpressorg.Client{
		BaseURL: "https://api.wordpress.org/plugins/info/1.2/", HTTP: doer,
		Now: func() time.Time { return time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC) },
	}
	info, err := client.PluginInfo(context.Background(), "demo-plugin")
	if err != nil {
		t.Fatal(err)
	}
	if info.Version != "2.0.0" || info.Name != "Demo Plugin" || info.RetrievedAt == "" {
		t.Fatalf("info = %+v", info)
	}
	if !strings.Contains(doer.url, "action=plugin_information") {
		t.Fatalf("request URL = %s", doer.url)
	}
}
