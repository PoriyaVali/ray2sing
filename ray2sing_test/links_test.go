package ray2sing_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/hiddify/ray2sing/ray2sing"
	"github.com/sagernet/sing-box/experimental/libbox"
	"golang.org/x/crypto/ssh"
)

const (
	testUUID      = "b831381d-6324-4d53-ad4f-8cda48b30811"
	testPublicKey = "_lTr65ANkSkzUNUZbHm1hHUmSx-sZTKE7ntMItUnumc"
	// The two keys of a 2022-blake3 server with several users: its own, and the user's.
	testTwoKeys = "MDEyMzQ1Njc4OWFiY2RlZg==:/+/+MDEyMzQ1Njc4OWFiZg=="
)

func encode(encoding *base64.Encoding, text string) string {
	return encoding.EncodeToString([]byte(text))
}

func vmess(fields string) string {
	return "vmess://" + encode(base64.StdEncoding, `{"v":"2","ps":"a","add":"1.2.3.4","port":"443","id":"`+testUUID+`","aid":"0",`+fields+`}`)
}

// Each link becomes a node with these settings, nil being for one that is not
// there, and sing-box takes it. A single node it does not take has it refuse the
// whole profile.
func TestLinks(t *testing.T) {
	extra := func(value string) string {
		return "&type=xhttp&path=%2Fup&extra=" + url.QueryEscape(value)
	}
	vless := "vless://" + testUUID + "@1.2.3.4:443?encryption=none"
	hysteria2 := "hysteria2://secret@1.2.3.4"
	for _, test := range []struct {
		name string
		link string
		want map[string]any
	}{
		// The names of parameters are written in every way.
		{"hysteria2 obfs", hysteria2 + ":443/?obfs=salamander&obfs-password=word&sni=a.example&insecure=1", map[string]any{
			"password": "secret", "obfs.type": "salamander", "obfs.password": "word", "tls.server_name": "a.example", "tls.insecure": true, "server_ports": nil,
		}},
		{"hysteria2 allowInsecure", hysteria2 + ":443/?allowInsecure=1&sni=a.example", map[string]any{"tls.insecure": true}},
		{"hysteria obfsParam", "hysteria://1.2.3.4:443?auth=abc&peer=a.example&upmbps=10&downmbps=50&alpn=h3&obfs=xplus&obfsParam=word", map[string]any{
			"auth_str": "abc", "obfs": "word", "tls.alpn": "h3",
		}},
		{"tuic", "tuic://" + testUUID + ":pass@1.2.3.4:443?congestion_control=bbr&udp_relay_mode=quic&allow_insecure=1&alpn=h3&sni=a.example", map[string]any{
			"uuid": testUUID, "password": "pass", "congestion_control": "bbr", "udp_relay_mode": "quic", "tls.insecure": true, "tls.alpn": "h3",
		}},
		{"tuic alpn", "tuic://" + testUUID + ":pass@1.2.3.4:443?alpn=tuic&sni=a.example&disable_sni=1", map[string]any{
			"tls.alpn": "tuic", "tls.disable_sni": true,
		}},
		{"vless packet_encoding", vless + "&security=none&packetEncoding=packet", map[string]any{"packet_encoding": "packetaddr"}},
		{"hysteria without speeds", "hysteria://1.2.3.4:443?auth=abc&sni=a.example&mport=5000-6000", map[string]any{
			"up_mbps": 10.0, "down_mbps": 50.0, "tls.server_name": "a.example", "server_ports": "5000:6000",
		}},
		{"tuic other congestion control", "tuic://" + testUUID + ":pass@1.2.3.4:443?congestion_control=none&sni=a.example", map[string]any{
			"congestion_control": nil, "tls.alpn": "h3",
		}},
		{"vless no packet encoding", vless + "&security=none&packetEncoding=none", map[string]any{"packet_encoding": ""}},

		// Values that sing-box does not know.
		{"hysteria2 no obfs", hysteria2 + ":443/?obfs=none&obfs-password=&sni=a.example", map[string]any{"obfs": nil}},
		{"vless no flow", vless + "&security=tls&sni=a.example&flow=none", map[string]any{"flow": nil}},
		{"vmess no cipher", vmess(`"net":"tcp","scy":"gun"`), map[string]any{"security": "auto"}},
		{"ss Xray's name", "ss://" + encode(base64.RawURLEncoding, "chacha20-poly1305:pass") + "@1.2.3.4:443#a", map[string]any{"method": "chacha20-ietf-poly1305"}},

		// Ports to hop between.
		{"hysteria2 ports", hysteria2 + ":443,5000-6000/?sni=a.example", map[string]any{"server_port": 443.0, "server_ports": []any{"443:443", "5000:6000"}}},
		{"hysteria2 port range", hysteria2 + ":5000-6000?sni=a.example#a:1-2", map[string]any{"server_port": 5000.0, "server_ports": "5000:6000", "tag": "a:1-2 § 0"}},
		{"hysteria2 mport", hysteria2 + ":443?sni=a.example&mport=5000-6000", map[string]any{"server_ports": "5000:6000"}},
		{"hysteria2 IPv6", "hysteria2://secret@[2001:db8::1]:443,5000-6000?sni=a.example", map[string]any{"server": "2001:db8::1", "server_ports": []any{"443:443", "5000:6000"}}},

		// Shadowsocks.
		{"ss two keys", "ss://" + encode(base64.StdEncoding, "2022-blake3-aes-128-gcm:"+testTwoKeys) + "@1.2.3.4:443#a", map[string]any{
			"method": "2022-blake3-aes-128-gcm", "password": testTwoKeys,
		}},
		{"ss plain", "ss://2022-blake3-aes-128-gcm:" + url.QueryEscape(testTwoKeys) + "@1.2.3.4:443#a", map[string]any{
			"method": "2022-blake3-aes-128-gcm", "password": testTwoKeys,
		}},
		{"ss any password", "ss://" + encode(base64.RawURLEncoding, "aes-256-gcm:a.b?c>d~e,é") + "@1.2.3.4:443#a", map[string]any{
			"method": "aes-256-gcm", "password": "a.b?c>d~e,é",
		}},
		{"ss slash in base64", "ss://" + encode(base64.StdEncoding, "aes-256-gcm:a?c?d?????") + "@1.2.3.4:443#a", map[string]any{
			"method": "aes-256-gcm", "password": "a?c?d?????",
		}},
		{"ss before SIP002", "ss://" + encode(base64.StdEncoding, "aes-256-gcm:p@ss/w:rd@1.2.3.4:8388") + "#a%20b", map[string]any{
			"method": "aes-256-gcm", "password": "p@ss/w:rd", "server": "1.2.3.4", "server_port": 8388.0, "tag": "a b § 0",
		}},
		{"ss plugin", "ss://" + encode(base64.RawURLEncoding, "aes-256-gcm:pass") + "@1.2.3.4:443/?plugin=" + url.QueryEscape("simple-obfs;obfs=http;obfs-host=a.example") + "#a", map[string]any{
			"method": "aes-256-gcm", "plugin": "obfs-local", "plugin_opts": "obfs=http;obfs-host=a.example",
		}},

		// VMess.
		{"vmess insecure", vmess(`"net":"ws","host":"a.example","path":"/w","tls":"tls","sni":"b.example","allowInsecure":"1","alpn":"","fp":""`), map[string]any{
			"tls.insecure": true, "tls.server_name": "b.example", "tls.alpn": "http/1.1", "transport.path": "/w", "transport.headers.Host": "a.example",
		}},
		{"vmess null", vmess(`"net":"tcp","host":null,"path":null,"tls":"","sni":null,"type":null`), map[string]any{"tls": nil, "transport": nil}},
		{"vmess grpc", vmess(`"net":"grpc","host":null,"path":"svc","tls":"tls","sni":null,"type":"gun"`), map[string]any{
			"tls.server_name": "1.2.3.4", "tls.alpn": "h2", "transport.type": "grpc", "transport.service_name": "svc",
		}},
		{"vmess in Xray's form", "vmess://" + testUUID + "@1.2.3.4:443?encryption=aes-128-gcm&type=ws&path=%2Fw&security=tls&sni=a.example#name", map[string]any{
			"uuid": testUUID, "security": "aes-128-gcm", "transport.path": "/w", "tls.server_name": "a.example", "tag": "name § 0",
		}},

		// TLS.
		{"trojan does not say TLS", "trojan://pass@1.2.3.4:443?sni=a.example#a", map[string]any{"tls.enabled": true, "tls.server_name": "a.example"}},
		{"trojan peer", "trojan://pass@1.2.3.4:443?peer=a.example#a", map[string]any{"tls.server_name": "a.example"}},
		{"trojan without TLS", "trojan://pass@1.2.3.4:443?security=none#a", map[string]any{"tls": nil}},
		{"trojan password", "trojan://dXNlcjpwYXNz:a@1.2.3.4:443?sni=a.example#a", map[string]any{"password": "dXNlcjpwYXNz:a"}},
		{"trojan password like base64", "trojan://dXNlcjpwYXNz@1.2.3.4:443?sni=a.example#a", map[string]any{"password": "dXNlcjpwYXNz"}},
		{"trojan reality", "trojan://pass@1.2.3.4:443?security=reality&sni=a.example&fp=firefox&sid=ab&pbk=" + testPublicKey, map[string]any{
			"tls.reality.public_key": testPublicKey, "tls.reality.short_id": "ab", "tls.utls.fingerprint": "firefox",
		}},
		{"SNI from the host", vless + "&security=tls&type=ws&host=a.example%2Cb.example&path=%2Fw", map[string]any{"tls.server_name": "a.example"}},
		{"unknown fingerprint", vless + "&security=tls&sni=a.example&fp=hellochrome_120", map[string]any{"tls.utls.fingerprint": "chrome"}},
		{"no fingerprint", vless + "&security=tls&sni=a.example", map[string]any{"tls.utls.fingerprint": "chrome"}},
		{"vision", vless + "&security=reality&sni=a.example&flow=xtls-rprx-vision-udp443&pbk=" + testPublicKey, map[string]any{"flow": "xtls-rprx-vision"}},
		{"ECH from DNS", vless + "&security=tls&sni=a.example&ech=b.example%2Bhttps%3A%2F%2F1.1.1.1%2Fdns-query", map[string]any{
			"tls.ech.enabled": true, "tls.ech.query_server_name": "b.example", "tls.ech.config": nil,
		}},
		{"no ECH", vless + "&security=tls&sni=a.example&ech=", map[string]any{"tls.ech": nil}},

		// Transports.
		{"ws", vless + "&security=tls&sni=a.example&type=ws&alpn=h2%2Chttp%2F1.1&path=%2Fw%3Fed%3D2048", map[string]any{
			"tls.alpn": "http/1.1", "transport.type": "ws", "transport.path": "/w", "transport.max_early_data": 2048.0,
		}},
		{"h2", vless + "&security=tls&sni=a.example&type=h2&host=a.example%2Cb.example&path=%2Fh", map[string]any{
			"transport.type": "http", "transport.host": []any{"a.example", "b.example"}, "transport.path": "/h",
		}},
		{"splithttp", vless + "&security=tls&sni=a.example&type=splithttp&path=%2Fx&host=a.example", map[string]any{
			"transport.type": "xhttp", "transport.path": "/x", "transport.host": "a.example",
		}},
		{"xhttp h3", vless + "&security=tls&sni=a.example&type=xhttp&alpn=h3&fp=chrome", map[string]any{"tls.alpn": "h3", "tls.utls": nil}},
		{"xhttp h3 and h2", vless + "&security=tls&sni=a.example&type=xhttp&alpn=h3%2Ch2&fp=chrome", map[string]any{"tls.alpn": []any{"h3", "h2"}, "tls.utls.enabled": true}},
		{"xhttp vmess", vmess(`"net":"xhttp","host":"a.example","path":"/x","tls":"tls","sni":"a.example","alpn":"h2","fp":"chrome"`), map[string]any{"tls.utls.enabled": true}},
		{"xhttp extra", vless + "&security=tls&sni=a.example&host=a.example" + extra(`{"path":"/no","headers":{"X-A":"b"},"scMaxEachPostBytes":"1000000","xmux":{"maxConcurrency":"16-32","hMaxRequestTimes":600}}`), map[string]any{
			"transport.path": "/up", "transport.host": "a.example", "transport.headers.X-A": "b",
			"transport.xmux.maxConcurrency": "16-32", "transport.xmux.hMaxRequestTimes": "600-600",
		}},
		{"xhttp download", vless + "&security=reality&sni=a.example&pbk=" + testPublicKey + extra(`{"downloadSettings":{
			"address":"b.example","port":8443,"network":"xhttp","security":"tls",
			"tlsSettings":{"serverName":"c.example","allowInsecure":true,"alpn":"h2,http/1.1","fingerprint":"firefox"},
			"xhttpSettings":{"path":"/down","host":"d.example","mode":"auto","extra":{"xmux":{"maxConnections":4}}}}}`), map[string]any{
			"transport.path": "/up", "transport.downloadSettings.path": "/down", "transport.downloadSettings.host": "d.example",
			"transport.downloadSettings.server": "b.example", "transport.downloadSettings.server_port": 8443.0,
			"transport.downloadSettings.xmux.maxConnections": "4-4", "transport.downloadSettings.tls.server_name": "c.example",
			"transport.downloadSettings.tls.insecure": true, "transport.downloadSettings.tls.alpn": []any{"h2", "http/1.1"},
			"transport.downloadSettings.tls.utls.fingerprint": "firefox",
		}},
		{"xhttp download over reality", vless + "&security=tls&sni=a.example" + extra(`{"downloadSettings":{
			"address":"1.2.3.5","port":443,"network":"xhttp","security":"reality",
			"realitySettings":{"serverName":"c.example","password":"`+testPublicKey+`","shortId":"ab"},"xhttpSettings":{"host":"","path":""}}}`), map[string]any{
			"transport.downloadSettings.path": "/up", "transport.downloadSettings.tls.server_name": "c.example",
			"transport.downloadSettings.tls.reality.public_key": testPublicKey, "transport.downloadSettings.tls.utls.fingerprint": "chrome",
		}},

		// Proxies.
		{"socks", "socks://user:pass@1.2.3.4:1080#a", map[string]any{"username": "user", "password": "pass"}},
		{"socks in base64", "socks://" + encode(base64.StdEncoding, "user:pa:ss") + "@1.2.3.4:1080#a", map[string]any{"username": "user", "password": "pa:ss"}},
		{"socks user", "socks://user@1.2.3.4:1080#a", map[string]any{"username": "user", "password": nil}},
		{"https", "https://user:pass@1.2.3.4:443?sni=a.example&insecure=0", map[string]any{"tls.server_name": "a.example", "tls.insecure": nil}},
		{"http", "http://user:pass@1.2.3.4:8080", map[string]any{"server_port": 8080.0, "tls": nil}},
		{"ssh", "ssh://user:pass@1.2.3.4:22", map[string]any{"user": "user", "password": "pass", "host_key": nil, "private_key": nil}},

		// Names.
		{"name with a percent sign", vless + "&security=none#100% free", map[string]any{"tag": "100% free § 0"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			node := convert(t, test.link)["outbounds"].([]any)[0]
			for path, want := range test.want {
				if got := lookup(node, path); !reflect.DeepEqual(got, want) {
					t.Errorf("%s is %v, not %v", path, got, want)
				}
			}
		})
	}
}

func TestSSHKeys(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	// A key is the whole file, or what is in it.
	for _, key := range []string{string(pem.EncodeToMemory(block)), base64.StdEncoding.EncodeToString(block.Bytes)} {
		link := "ssh://user@1.2.3.4:22/?pk=" + url.QueryEscape(key) + "&hk=" + url.QueryEscape(string(ssh.MarshalAuthorizedKey(hostKey)))
		node := convert(t, link)["outbounds"].([]any)[0]
		signer, err := ssh.ParsePrivateKey([]byte(lookup(node, "private_key").(string)))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(signer.PublicKey().Marshal(), hostKey.Marshal()) {
			t.Error("it is another key")
		}
	}
}

func TestWireGuardLinks(t *testing.T) {
	private := encode(base64.StdEncoding, "0123456789abcdef0123456789abcd?>")
	public := encode(base64.StdEncoding, "fedcba9876543210fedcba98765432?>")
	parameters := "address=10.0.0.2%2F32%2Cfd00%3A%3A2&mtu=1280&reserved=1%2C2%2C3&publickey="
	for _, link := range []string{
		"wireguard://" + url.QueryEscape(private) + "@1.2.3.4:51820?" + parameters + url.QueryEscape(public) + "#a",
		"wg://1.2.3.4:51820?pk=" + private + "&" + parameters + public, // with a plus sign
	} {
		endpoint := convert(t, link)["endpoints"].([]any)[0]
		for path, want := range map[string]any{
			"type": "wireguard", "private_key": private, "mtu": 1280.0, "address": []any{"10.0.0.2/32", "fd00::2/128"},
		} {
			if got := lookup(endpoint, path); !reflect.DeepEqual(got, want) {
				t.Errorf("%s: %s is %v, not %v", link, path, got, want)
			}
		}
		peer := endpoint.(map[string]any)["peers"].([]any)[0]
		for path, want := range map[string]any{
			"address": "1.2.3.4", "port": 51820.0, "public_key": public, "reserved": "AQID",
		} {
			if got := lookup(peer, path); !reflect.DeepEqual(got, want) {
				t.Errorf("%s: %s is %v, not %v", link, path, got, want)
			}
		}
	}
}

// A subscription is a list of links in base64, which some panels break into lines.
func TestSubscription(t *testing.T) {
	links := ""
	for i := range 5 {
		links += fmt.Sprintf("trojan://pass%d@1.2.3.4:443?sni=a.example#name %d\r\n", i, i)
	}
	encoded := encode(base64.StdEncoding, links)
	lines := ""
	for rest := encoded; rest != ""; {
		length := min(76, len(rest))
		lines += rest[:length] + "\n"
		rest = rest[length:]
	}
	for _, subscription := range []string{links, encoded, lines, strings.ReplaceAll(lines, "\n", "\r\n")} {
		outbounds := convert(t, subscription)["outbounds"].([]any)
		if len(outbounds) != 5 {
			t.Fatalf("%d nodes of 5 in %q", len(outbounds), subscription)
		}
		for i, outbound := range outbounds {
			if got, want := lookup(outbound, "password"), fmt.Sprintf("pass%d", i); got != want {
				t.Errorf("password is %v, not %s", got, want)
			}
		}
	}
}

// convert returns the config that links become, if sing-box takes it.
func convert(t *testing.T, links string) map[string]any {
	t.Helper()
	ctx := libbox.BaseContext(nil)
	options, err := ray2sing.Ray2SingboxOptions(ctx, links, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = libbox.CheckConfigOptions(options); err != nil {
		t.Errorf("sing-box refuses it: %v", err)
	}
	content, err := options.MarshalJSONContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err = json.Unmarshal(content, &config); err != nil {
		t.Fatal(err)
	}
	return config
}

func lookup(value any, path string) any {
	for _, key := range strings.Split(path, ".") {
		object, _ := value.(map[string]any)
		value = object[key]
	}
	return value
}
