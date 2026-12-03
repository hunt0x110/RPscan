package inventory_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hunt0x110/rpscan/internal/analyzer"
	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/engines/inventory"
	"github.com/hunt0x110/rpscan/internal/evidence"
)

func TestExtractFindsOnlyObservedPluginAndThemePaths(t *testing.T) {
	body := `
<link rel="stylesheet" href="/wp-content/themes/demo-theme/style.css?ver=1.4.2">
<script src="/wp-content/plugins/demo-plugin/app.js?ver=2.1"></script>
<script src="/wp-content/pluginsX/not-a-plugin/app.js"></script>
`
	assets := inventory.Extract(body)
	if len(assets) != 2 {
		t.Fatalf("assets = %+v, want plugin and theme", assets)
	}
	byKind := map[contracts.ComponentType]inventory.Asset{}
	for _, asset := range assets {
		byKind[asset.Kind] = asset
	}
	if plugin := byKind[contracts.ComponentPlugin]; plugin.Slug != "demo-plugin" || plugin.Version != "2.1" {
		t.Fatalf("plugin = %+v", plugin)
	}
	if theme := byKind[contracts.ComponentTheme]; theme.Slug != "demo-theme" || theme.Version != "1.4.2" {
		t.Fatalf("theme = %+v", theme)
	}
}

func TestExtractRejectsBuildHashAsVersion(t *testing.T) {
	assets := inventory.Extract(`<script src="/wp-content/plugins/demo/app.js?ver=abc123"></script>`)
	if len(assets) != 1 {
		t.Fatalf("assets = %+v", assets)
	}
	if assets[0].Version != "" {
		t.Fatalf("build hash accepted as version: %+v", assets[0])
	}
}

func TestInventoryEvidenceRedactsAssetQuerySecrets(t *testing.T) {
	emit := analyzer.New()
	recorder := evidence.New()
	in := contracts.EngineInput{
		Mode: contracts.ModeRemotePassive, Now: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC),
		Root: &contracts.FetchResult{
			URL: "https://example.test/", Status: http.StatusOK, Headers: make(http.Header),
			Body: []byte(`<script src="/wp-content/plugins/demo/app.js?ver=1.0&token=SUPER_SECRET"></script>`),
		},
		Evidence: recorder, Emit: emit,
	}
	if _, err := (&inventory.Engine{}).Run(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	items := recorder.Items()
	if len(items) != 1 {
		t.Fatalf("evidence items = %d", len(items))
	}
	if strings.Contains(items[0].Excerpt, "SUPER_SECRET") {
		t.Fatalf("asset query secret leaked into evidence: %s", items[0].Excerpt)
	}
}

func TestCoreVersionFromAssets(t *testing.T) {
	if got := inventory.CoreVersionFromAssets(`<script src="/wp-includes/js/jquery.js?ver=6.4.2"></script>`); got != "6.4.2" {
		t.Fatalf("core version = %q, want 6.4.2", got)
	}
	if got := inventory.CoreVersionFromAssets(`<script src="/wp-content/plugins/demo/app.js?ver=2.0"></script>`); got != "" {
		t.Fatalf("plugin asset misidentified as core: %q", got)
	}
}
