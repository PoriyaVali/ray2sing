package ray2sing_test

import (
	"testing"

	"github.com/hiddify/ray2sing/ray2sing"
)

func TestWiregaurd(t *testing.T) {

	url := "wg://server:222/?pk=cHJpdmF0ZSBrZXkgb2YgdGhlIGNsaWVudCwgMzIgYiE=&local_address=10.0.0.2/24&peer_pk=cHVibGljIGtleSBvZiB0aGUgc2VydmVyLCAzMiBieSE=&pre_shared_key=a2V5IHRoYXQgYm90aCBvZiB0aGVtIGhhdmUgaGVyZSE=&workers=2&mtu=1280&reserved=0,0,0"

	// Define the expected JSON structure
	expectedJSON := `
	{
		"endpoints": [
		  {
			"type": "wireguard",
			"tag": "wireguard § 0",
			"mtu": 1280,
			"address": "10.0.0.2/24",
			"private_key": "cHJpdmF0ZSBrZXkgb2YgdGhlIGNsaWVudCwgMzIgYiE=",
			"peers": [
			  {
				"address": "server",
				"port": 222,
				"public_key": "cHVibGljIGtleSBvZiB0aGUgc2VydmVyLCAzMiBieSE=",
				"pre_shared_key": "a2V5IHRoYXQgYm90aCBvZiB0aGVtIGhhdmUgaGVyZSE=",
				"allowed_ips": ["0.0.0.0/0", "::/0"],
				"reserved": "AAAA"
			  }
			],
			"workers": 2
		  }
		]
	  }
	`
	ray2sing.CheckUrlAndJson(url, expectedJSON, t)
}
