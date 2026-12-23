package ray2sing

import (
	"bytes"
	"context"
	stdJSON "encoding/json"
	"testing"

	"github.com/sagernet/sing-box/experimental/libbox"
	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

func CheckUrlAndJson(url string, expectedJSON string, t *testing.T) {
	t.Helper()
	ctx := libbox.BaseContext(nil)
	configJson, err := Ray2Singbox(ctx, url, false)
	if err != nil {
		t.Fatalf("Error parsing URL: %v", err)
	}
	expected, err := normalizeConfig(ctx, []byte(expectedJSON))
	if err != nil {
		t.Fatalf("Failed to unmarshal expected JSON: %v", err)
	}
	config, err := normalizeConfig(ctx, configJson)
	if err != nil {
		t.Fatalf("Failed to unmarshal config JSON: %v\n%s", err, configJson)
	}
	if config != expected {
		t.Errorf("Parsed options do not match expected configuration. Got\n%s\n\n =====want====\n%s", config, expected)
	}
}

// normalizeConfig writes a config the way sing-box itself does, so that two of
// them can be compared.
func normalizeConfig(ctx context.Context, content []byte) (string, error) {
	config, err := json.UnmarshalExtendedContext[T.Options](ctx, content)
	if err != nil {
		return "", err
	}
	normalized, err := json.MarshalContext(ctx, config)
	if err != nil {
		return "", err
	}
	var indented bytes.Buffer
	if err = stdJSON.Indent(&indented, normalized, "", "  "); err != nil {
		return "", err
	}
	return indented.String(), nil
}
