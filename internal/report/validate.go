package report

import (
	"embed"
	"fmt"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/hunt0x110/rpscan/internal/contracts"
)

// The schemas are embedded so the binary works outside the repository. A test
// asserts these copies are byte-identical to the normative files in schemas/.
//
//go:embed assets/report.v1.schema.json assets/finding.v1.schema.json assets/scope.v1.schema.json
var schemaFS embed.FS

// SchemaVersion is the report schema this build writes.
const SchemaVersion = "1.0.0"

func compileSchema(name string) (*jsonschema.Schema, error) {
	data, err := schemaFS.ReadFile("assets/" + name)
	if err != nil {
		return nil, fmt.Errorf("report: embedded schema %s: %w", name, err)
	}
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(data)))
	if err != nil {
		return nil, fmt.Errorf("report: parse schema %s: %w", name, err)
	}
	c := jsonschema.NewCompiler()
	url := "https://rpscan.local/schemas/" + name
	if err := c.AddResource(url, doc); err != nil {
		return nil, fmt.Errorf("report: add schema %s: %w", name, err)
	}
	return c.Compile(url)
}

// ValidateReport checks a report against report.v1.schema.json.
func ValidateReport(r contracts.Report) error {
	sch, err := compileSchema("report.v1.schema.json")
	if err != nil {
		return err
	}
	raw, err := toJSONValue(r)
	if err != nil {
		return err
	}
	if err := sch.Validate(raw); err != nil {
		return fmt.Errorf("report does not match schema %s: %w", SchemaVersion, err)
	}
	return nil
}

// ValidateReportJSON validates raw report bytes.
func ValidateReportJSON(data []byte) error {
	sch, err := compileSchema("report.v1.schema.json")
	if err != nil {
		return err
	}
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(data)))
	if err != nil {
		return fmt.Errorf("input is not valid JSON: %w", err)
	}
	if err := sch.Validate(doc); err != nil {
		return fmt.Errorf("report does not match schema %s: %w", SchemaVersion, err)
	}
	return nil
}

// ValidateScopeJSON validates a JSON scope document.
func ValidateScopeJSON(data []byte) error {
	sch, err := compileSchema("scope.v1.schema.json")
	if err != nil {
		return err
	}
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(data)))
	if err != nil {
		return fmt.Errorf("input is not valid JSON: %w", err)
	}
	return sch.Validate(doc)
}
