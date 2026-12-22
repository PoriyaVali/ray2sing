package ray2sing_test

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/hiddify/ray2sing/ray2sing"
)

type roundTripper func(request *http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestBeePass(t *testing.T) {
	url := "ssconf://s3.amazonaws.com/beedynconprd/ng4lf90ip01zstlyle4r0t56x1qli4cvmt2ws6nh0kdz1jpgzyedogxt3mpxfbxi.json#BeePass"

	// Define the expected JSON structure
	expectedJSON := `{
		"outbounds": [
			{
				"type": "shadowsocks",
				"tag": "BeePass § 0",
				"server": "beacomf.xyz",
				"server_port": 8080,
				"method": "chacha20-ietf-poly1305",
				"password": "nfzmfcBTcsj287NxNgMZDu"
			}
		]
	}`

	// The server gives the port as a number or in quotes, or answers with a link.
	defaultTransport := http.DefaultTransport
	defer func() { http.DefaultTransport = defaultTransport }()
	for _, answer := range []string{
		`{"server":"beacomf.xyz","server_port":"8080","password":"nfzmfcBTcsj287NxNgMZDu","method":"chacha20-ietf-poly1305"}`,
		`{"server":"beacomf.xyz","server_port":8080,"password":"nfzmfcBTcsj287NxNgMZDu","method":"chacha20-ietf-poly1305"}`,
		"ss://chacha20-ietf-poly1305:nfzmfcBTcsj287NxNgMZDu@beacomf.xyz:8080#BeePass\n",
	} {
		http.DefaultTransport = roundTripper(func(request *http.Request) (*http.Response, error) {
			if want := "https" + strings.TrimSuffix(strings.TrimPrefix(url, "ssconf"), "#BeePass"); request.URL.String() != want {
				t.Errorf("asked for %s, not %s", request.URL, want)
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(answer)), Request: request}, nil
		})
		ray2sing.CheckUrlAndJson(url, expectedJSON, t)
	}
}
