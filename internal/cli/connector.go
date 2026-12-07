package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hunt0x110/rpscan/internal/connector"
)

func (a *app) cmdConnector(args []string) int {
	if len(args) == 0 {
		a.connectorUsage()
		return ExitConfig
	}
	switch args[0] {
	case "pair":
		return a.cmdConnectorPair(args[1:])
	case "inventory":
		return a.cmdConnectorInventory(args[1:])
	case "scan":
		return a.cmdConnectorScan(args[1:])
	case "list":
		return a.cmdConnectorList(args[1:])
	case "forget":
		return a.cmdConnectorForget(args[1:])
	case "--help", "-h", "help":
		a.connectorUsage()
		return ExitOK
	default:
		a.connectorUsage()
		return ExitConfig
	}
}

func (a *app) connectorUsage() {
	w := a.out
	s := a.style
	fmt.Fprintln(w, s.Bold("rpscan connector")+" — optional read-only WordPress Connector plugin")
	fmt.Fprintln(w, "  rpscan connector pair --site https://blog.example [--label NAME]")
	fmt.Fprintln(w, "  rpscan connector inventory --site https://blog.example [--out FILE]")
	fmt.Fprintln(w, "  rpscan connector scan --site https://blog.example [--out FILE] [--fail-on warn|fail]")
	fmt.Fprintln(w, "  rpscan connector list")
	fmt.Fprintln(w, "  rpscan connector forget --site https://blog.example")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "The plugin lives in wordpress-plugin/rezhunting-security-evidence-connector. Pairing prints a token")
	fmt.Fprintln(w, "once; paste it into Settings → RPscan Connector. Tokens are stored with 0600")
	fmt.Fprintln(w, "permissions and never written into reports. Remote sites must use HTTPS.")
}

func (a *app) cmdConnectorPair(args []string) int {
	fs := flag.NewFlagSet("connector pair", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	site := fs.String("site", "", "site base URL")
	label := fs.String("label", "", "human label for this pairing")
	expiresDays := fs.Int("expires-days", 30, "token lifetime in days (0 = no expiry)")
	storePath := fs.String("store", connector.StorePath(a.env), "pairing store path")
	if err := fs.Parse(args); err != nil {
		code, ok := flagParseResult(err)
		if !ok {
			return code
		}
		return code
	}
	if strings.TrimSpace(*site) == "" {
		a.errorf("--site is required\n")
		return ExitConfig
	}
	if *expiresDays < 0 || *expiresDays > 365 {
		a.errorf("--expires-days must be between 0 and 365\n")
		return ExitConfig
	}
	normalized, err := connector.NormalizeSite(*site)
	if err != nil {
		a.errorf("%v\n", err)
		return ExitConfig
	}
	token, err := connector.GenerateToken()
	if err != nil {
		a.errorf("%v\n", err)
		return ExitConfig
	}
	pairing := connector.Pairing{
		Site:      normalized,
		Token:     token,
		Label:     strings.TrimSpace(*label),
		CreatedAt: time.Now().UTC(),
	}
	if *expiresDays > 0 {
		pairing.ExpiresAt = pairing.CreatedAt.AddDate(0, 0, *expiresDays)
	}
	store, err := connector.LoadStore(*storePath)
	if err != nil {
		a.errorf("%v\n", err)
		return ExitConfig
	}
	store.Upsert(pairing)
	if err := connector.SaveStore(*storePath, store); err != nil {
		a.errorf("%v\n", err)
		return ExitConfig
	}
	if a.json {
		a.printJSON(map[string]any{
			"site": normalized, "token": token,
			"fingerprint": connector.Fingerprint(token),
			"expires_at":  pairing.ExpiresAt, "store": *storePath,
			"store_scope": "local file, 0600; token is printed once",
		})
		return ExitOK
	}
	fmt.Fprintf(a.out, "%s pairing created for %s\n", a.style.Green("✓"), normalized)
	fmt.Fprintf(a.out, "  fingerprint %s\n", connector.Fingerprint(pairing.Token))
	fmt.Fprintf(a.out, "  stored in   %s (0600)\n", *storePath)
	if *expiresDays > 0 {
		fmt.Fprintf(a.out, "  expires     %s\n", pairing.ExpiresAt.Format(time.RFC3339))
	} else {
		fmt.Fprintln(a.out, "  expires     never (revoke it from the plugin when done)")
	}
	fmt.Fprintln(a.out)
	fmt.Fprintln(a.out, a.style.Bold("Paste this token into WordPress → Settings → RPscan Connector:"))
	fmt.Fprintf(a.out, "  %s\n", pairing.Token)
	fmt.Fprintln(a.out)
	fmt.Fprintln(a.out, a.style.Dim("The token is displayed once. RPscan stores it locally; the plugin stores only a hash."))
	fmt.Fprintf(a.out, "  next: rpscan connector inventory --site %s\n", normalized)
	return ExitOK
}

func (a *app) cmdConnectorInventory(args []string) int {
	fs := flag.NewFlagSet("connector inventory", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	site := fs.String("site", "", "site base URL")
	token := fs.String("token", "", "pairing token (default: read from the pairing store)")
	outPath := fs.String("out", "rpscan-connector-inventory.json", "output JSON path")
	storePath := fs.String("store", connector.StorePath(a.env), "pairing store path")
	allowLoopback := fs.Bool("allow-loopback-http", false, "allow plain HTTP to 127.0.0.1/localhost labs")
	withChecks := fs.Bool("checks", true, "also fetch configuration checks")
	if err := fs.Parse(args); err != nil {
		code, ok := flagParseResult(err)
		if !ok {
			return code
		}
		return code
	}
	if strings.TrimSpace(*site) == "" {
		a.errorf("--site is required\n")
		return ExitConfig
	}
	normalized, err := connector.NormalizeSite(*site)
	if err != nil {
		a.errorf("%v\n", err)
		return ExitConfig
	}
	sess, code := a.connectorSession(*site, *token, *storePath, *allowLoopback)
	if sess == nil {
		return code
	}
	client, normalized, store, storeErr := sess.client, sess.site, sess.store, sess.storeErr
	ping, err := client.Ping(a.ctx)
	if err != nil {
		a.connectorError(err)
		return ExitPolicy
	}
	inv, err := client.Inventory(a.ctx)
	if err != nil {
		a.connectorError(err)
		return ExitError
	}
	payload := map[string]any{
		"site":       normalized,
		"fetched_at": time.Now().UTC(),
		"plugin":     ping,
		"inventory":  inv,
		"limitations": []string{
			"Inventory reflects what the WordPress installation reports about itself; server-side files are not read remotely.",
			"Remote code analysis still requires the source on this machine and `rpscan audit-local`.",
			"The connector performs read-only requests; it cannot change site files or settings.",
		},
	}
	if *withChecks {
		checks, cerr := client.Checks(a.ctx)
		if cerr != nil {
			payload["checks_error"] = cerr.Error()
		} else {
			payload["checks"] = checks
		}
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		a.errorf("cannot encode inventory: %v\n", err)
		return ExitError
	}
	if dir := filepath.Dir(*outPath); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			a.errorf("cannot create output dir: %v\n", err)
			return ExitReport
		}
	}
	if err := os.WriteFile(*outPath, append(data, '\n'), 0o600); err != nil {
		a.errorf("cannot write inventory: %v\n", err)
		return ExitReport
	}
	if storeErr == nil {
		if pairing, ferr := store.Find(normalized); ferr == nil {
			pairing.LastUsedAt = time.Now().UTC()
			store.Upsert(pairing)
			_ = connector.SaveStore(*storePath, store)
		}
	}
	if a.json {
		a.printJSON(payload)
		return ExitOK
	}
	fmt.Fprintf(a.out, "%s connector %s · plugin %s · WordPress %s · PHP %s\n",
		a.style.Green("✓"), normalized, ping.PluginVersion, ping.WordPress, ping.PHP)
	fmt.Fprintf(a.out, "  plugins    %d installed\n", len(inv.Plugins))
	fmt.Fprintf(a.out, "  themes     %d installed\n", len(inv.Themes))
	fmt.Fprintf(a.out, "  output     %s\n", *outPath)
	if _, failed := payload["checks_error"]; failed {
		fmt.Fprintf(a.out, "  checks     %s\n", a.style.Orange("unavailable: "+payload["checks_error"].(string)))
	} else {
		fmt.Fprintf(a.out, "  checks     included\n")
	}
	fmt.Fprintln(a.out, a.style.Dim("  read-only: no site file or setting was modified"))
	return ExitOK
}

// cmdConnectorScan fetches the last dashboard scan the WordPress administrator
// ran, so a CI job can consume the exact report the site shows. Read-only.
func (a *app) cmdConnectorScan(args []string) int {
	fs := flag.NewFlagSet("connector scan", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	site := fs.String("site", "", "site base URL")
	token := fs.String("token", "", "pairing token (default: read from the pairing store)")
	outPath := fs.String("out", "rpscan-connector-scan.json", "output JSON path")
	storePath := fs.String("store", connector.StorePath(a.env), "pairing store path")
	allowLoopback := fs.Bool("allow-loopback-http", false, "allow plain HTTP to 127.0.0.1/localhost labs")
	failOn := fs.String("fail-on", "", "exit 4 when the scan has this status or worse (warn|fail)")
	if err := fs.Parse(args); err != nil {
		code, ok := flagParseResult(err)
		if !ok {
			return code
		}
		return code
	}
	if strings.TrimSpace(*site) == "" {
		a.errorf("--site is required\n")
		return ExitConfig
	}
	if *failOn != "" && *failOn != "warn" && *failOn != "fail" {
		a.errorf("--fail-on accepts warn or fail\n")
		return ExitConfig
	}
	sess, code := a.connectorSession(*site, *token, *storePath, *allowLoopback)
	if sess == nil {
		return code
	}
	client, normalized, store, storeErr := sess.client, sess.site, sess.store, sess.storeErr
	report, err := client.Scan(a.ctx)
	if err != nil {
		a.connectorError(err)
		return ExitError
	}
	counts := report.Summarize()
	if counts.Total == 0 {
		a.errorf("the site has no stored dashboard scan yet; run a scan in wp-admin first\n")
		return ExitPolicy
	}
	payload := map[string]any{
		"site":        normalized,
		"fetched_at":  time.Now().UTC(),
		"plugin":      report.Plugin,
		"server_time": report.ServerTime,
		"summary":     counts,
		"scan":        report.Scan,
		"inventory":   report.Inventory,
		"limitations": []string{
			"These observations come from inside WordPress; server, edge and network behaviour needs `rpscan scan`.",
			"A PASS does not prove the site is safe and NOT RUN is not a PASS.",
			"The connector is read-only: no file, setting, post or user is changed.",
		},
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		a.errorf("cannot encode scan: %v\n", err)
		return ExitError
	}
	if dir := filepath.Dir(*outPath); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			a.errorf("cannot create output dir: %v\n", err)
			return ExitReport
		}
	}
	if err := os.WriteFile(*outPath, append(data, '\n'), 0o600); err != nil {
		a.errorf("cannot write scan report: %v\n", err)
		return ExitReport
	}
	if storeErr == nil {
		if pairing, ferr := store.Find(normalized); ferr == nil {
			pairing.LastUsedAt = time.Now().UTC()
			store.Upsert(pairing)
			_ = connector.SaveStore(*storePath, store)
		}
	}
	if a.json {
		a.printJSON(payload)
	} else {
		fmt.Fprintf(a.out, "%s connector scan %s · plugin %s · WordPress %s\n",
			a.style.Green("✓"), normalized, report.Plugin.PluginVersion, report.Plugin.WordPressVersion)
		fmt.Fprintf(a.out, "  scan       %s · %s · %s · %d check(s)\n", counts.ScanID, counts.Mode, counts.Status, counts.Total)
		fmt.Fprintf(a.out, "  status     pass=%d warn=%d fail=%d not_run=%d not_applicable=%d error=%d\n",
			counts.Summary["pass"], counts.Summary["warn"], counts.Summary["fail"],
			counts.Summary["not_run"], counts.Summary["not_applicable"], counts.Summary["error"])
		fmt.Fprintf(a.out, "  severity   critical=%d high=%d medium=%d low=%d\n",
			counts.Severity["critical"], counts.Severity["high"], counts.Severity["medium"], counts.Severity["low"])
		fmt.Fprintf(a.out, "  output     %s\n", *outPath)
		fmt.Fprintln(a.out, a.style.Dim("  read-only: the site was only asked for its stored report"))
	}
	if *failOn == "fail" && counts.Summary["fail"] > 0 {
		return ExitPolicy
	}
	if *failOn == "warn" && (counts.Summary["fail"] > 0 || counts.Summary["warn"] > 0) {
		return ExitPolicy
	}
	return ExitOK
}

// connectorSession resolves the pairing token (flag or store), normalises the
// site and builds a client. It returns a nil session with an exit code when the
// configuration is unusable, so callers stay short.
type connectorSession struct {
	client   *connector.Client
	site     string
	store    connector.Store
	storeErr error
}

func (a *app) connectorSession(site, token, storePath string, allowLoopback bool) (*connectorSession, int) {
	if strings.TrimSpace(site) == "" {
		a.errorf("--site is required\n")
		return nil, ExitConfig
	}
	normalized, err := connector.NormalizeSite(site)
	if err != nil {
		a.errorf("%v\n", err)
		return nil, ExitConfig
	}
	useToken := strings.TrimSpace(token)
	var store connector.Store
	var storeErr error
	if useToken == "" {
		store, storeErr = connector.LoadStore(storePath)
		if storeErr != nil {
			a.errorf("%v\n", storeErr)
			return nil, ExitConfig
		}
		pairing, err := store.Find(normalized)
		if err != nil {
			a.errorf("%v (run: rpscan connector pair --site %s)\n", err, normalized)
			return nil, ExitConfig
		}
		if !pairing.ExpiresAt.IsZero() && time.Now().UTC().After(pairing.ExpiresAt) {
			a.errorf("stored token for %s expired at %s; re-pair or extend it in the plugin\n", normalized, pairing.ExpiresAt.Format(time.RFC3339))
			return nil, ExitPolicy
		}
		useToken = pairing.Token
	}
	client, err := connector.New(normalized, useToken, allowLoopback)
	if err != nil {
		a.errorf("%v\n", err)
		return nil, ExitConfig
	}
	return &connectorSession{client: client, site: normalized, store: store, storeErr: storeErr}, ExitOK
}

func (a *app) connectorError(err error) {
	switch {
	case errors.Is(err, connector.ErrUnauthorized):
		a.errorf("the site rejected the token (HTTP 401). Re-pair or check the plugin settings.\n")
	case errors.Is(err, connector.ErrForbidden):
		a.errorf("the site denied this request (HTTP 403). The token may lack the required capability.\n")
	case errors.Is(err, connector.ErrInsecureOrigin):
		a.errorf("%v\n", err)
	default:
		a.errorf("connector request failed: %v\n", err)
	}
}

func (a *app) cmdConnectorList(args []string) int {
	fs := flag.NewFlagSet("connector list", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	storePath := fs.String("store", connector.StorePath(a.env), "pairing store path")
	if err := fs.Parse(args); err != nil {
		code, ok := flagParseResult(err)
		if !ok {
			return code
		}
		return code
	}
	store, err := connector.LoadStore(*storePath)
	if err != nil {
		a.errorf("%v\n", err)
		return ExitConfig
	}
	if a.json {
		out := make([]map[string]any, 0, len(store.Connectors))
		for _, p := range store.Connectors {
			out = append(out, map[string]any{
				"site": p.Site, "label": p.Label, "fingerprint": connector.Fingerprint(p.Token),
				"created_at": p.CreatedAt, "expires_at": p.ExpiresAt, "last_used_at": p.LastUsedAt,
			})
		}
		a.printJSON(map[string]any{"store": *storePath, "connectors": out})
		return ExitOK
	}
	if len(store.Connectors) == 0 {
		fmt.Fprintf(a.out, "%s no pairings in %s\n", a.style.Dim("·"), *storePath)
		return ExitOK
	}
	fmt.Fprintf(a.out, "%s\n", a.style.Bold("CONNECTOR PAIRINGS"))
	for _, p := range store.Connectors {
		expiry := "no expiry"
		if !p.ExpiresAt.IsZero() {
			expiry = "expires " + p.ExpiresAt.Format("2006-01-02")
		}
		fmt.Fprintf(a.out, "  %-40s %s  %s\n", p.Site, connector.Fingerprint(p.Token), a.style.Dim(expiry))
	}
	return ExitOK
}

func (a *app) cmdConnectorForget(args []string) int {
	fs := flag.NewFlagSet("connector forget", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	site := fs.String("site", "", "site base URL")
	storePath := fs.String("store", connector.StorePath(a.env), "pairing store path")
	if err := fs.Parse(args); err != nil {
		code, ok := flagParseResult(err)
		if !ok {
			return code
		}
		return code
	}
	if strings.TrimSpace(*site) == "" {
		a.errorf("--site is required\n")
		return ExitConfig
	}
	normalized, err := connector.NormalizeSite(*site)
	if err != nil {
		a.errorf("%v\n", err)
		return ExitConfig
	}
	store, err := connector.LoadStore(*storePath)
	if err != nil {
		a.errorf("%v\n", err)
		return ExitConfig
	}
	removed := store.Remove(normalized)
	if err := connector.SaveStore(*storePath, store); err != nil {
		a.errorf("%v\n", err)
		return ExitConfig
	}
	if a.json {
		a.printJSON(map[string]any{"site": normalized, "removed": removed})
		return ExitOK
	}
	if removed {
		fmt.Fprintf(a.out, "%s removed local pairing for %s\n", a.style.Green("✓"), normalized)
	} else {
		fmt.Fprintf(a.out, "%s no local pairing for %s\n", a.style.Dim("·"), normalized)
	}
	fmt.Fprintln(a.out, a.style.Dim("  local only: revoke the token in WordPress → Settings → RPscan Connector too."))
	return ExitOK
}
