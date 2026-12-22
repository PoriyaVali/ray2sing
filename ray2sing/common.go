package ray2sing

//based on https://github.com/XTLS/Xray-core/issues/91
//todo merge with https://github.com/XTLS/libXray/
import (
	"fmt"
	"net"
	"net/url"
	"strconv"

	"strings"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	T "github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
)

const USER_AGENT string = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36"

type ParserFunc func(string) (*option.Outbound, error)
type EndpointParserFunc func(string) (*T.Endpoint, error)

func getTLSOptions(decoded map[string]string) T.OutboundTLSOptionsContainer {
	if !(decoded["tls"] == "tls" || decoded["security"] == "tls" || decoded["security"] == "reality") {
		return T.OutboundTLSOptionsContainer{TLS: nil}
	}

	// A link behind a CDN often names the server in host only, and its address
	// is an IP. Other clients take that for the SNI.
	serverName := firstOf(decoded, "sni", "peer")
	if serverName == "" {
		serverName = firstHost(decoded)
	}
	if serverName == "" {
		serverName = decoded["add"]
	}

	tlsOptions := &option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: serverName,
		Insecure:   isInsecure(decoded),
		DisableSNI: getOneOfN(decoded, "", "nosni") != "",
		ECH:        getECHOptions(decoded),
		// TLSTricks:  getTricksOptions(decoded),
	}
	if !tlsOptions.DisableSNI {
		tlsOptions.UTLS = getUTLSOptions(decoded["fp"])
	}

	if security := decoded["security"]; security == "reality" {
		tlsOptions.Reality = &option.OutboundRealityOptions{
			Enabled:   true,
			PublicKey: decoded["pbk"],
			ShortID:   decoded["sid"],
		}
	}

	// getTransportOptions has replaced it for the transports that speak one
	// version of HTTP only.
	if alpn := decoded["alpn"]; alpn != "" {
		tlsOptions.ALPN = strings.Split(alpn, ",")
	}
	if net := getTransport(decoded); net == "quic" || net == "xhttp" && isHTTP3(tlsOptions.ALPN) {
		tlsOptions.UTLS = nil // it does not do QUIC
	}
	return T.OutboundTLSOptionsContainer{
		TLS: tlsOptions,
	}

}

// getUTLSOptions makes the ClientHello that of a browser: chrome if the link
// does not say, as in other clients. One that sing-box does not know would have
// it refuse the whole profile.
func getUTLSOptions(fingerprint string) *option.OutboundUTLSOptions {
	fingerprint = strings.ToLower(fingerprint)
	switch fingerprint {
	case "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized":
	default:
		fingerprint = "chrome"
	}
	return &option.OutboundUTLSOptions{
		Enabled:     true,
		Fingerprint: fingerprint,
	}
}

// getECHOptions reads the ech of a link: the config list itself, or where to
// ask for it, such as "example.com+https://1.1.1.1/dns-query". sing-box asks its
// own DNS server. A plus sign in a link may have become a space.
func getECHOptions(decoded map[string]string) *option.OutboundECHOptions {
	ech := strings.TrimSpace(decoded["ech"])
	switch ech {
	case "", "0", "false":
		return nil
	case "1", "true":
		return &option.OutboundECHOptions{Enabled: true}
	}
	options := &option.OutboundECHOptions{Enabled: true}
	if strings.Contains(ech, "://") {
		if i := strings.IndexAny(ech, "+ "); i > 0 && i < strings.Index(ech, "://") {
			options.QueryServerName = ech[:i]
		}
		return options
	}
	if !strings.Contains(ech, "-----BEGIN ECH CONFIGS-----") {
		ech = "-----BEGIN ECH CONFIGS-----\n" + strings.ReplaceAll(ech, " ", "+") + "\n-----END ECH CONFIGS-----"
	}
	options.Config = badoption.Listable[string]{ech}
	return options
}

// getPacketEncoding returns how UDP is carried by VMess and VLESS.
func getPacketEncoding(decoded map[string]string) string {
	switch strings.ToLower(decoded["packetencoding"]) {
	case "none":
		return ""
	case "packet", "packetaddr":
		return "packetaddr"
	}
	return "xudp"
}

func getTricksOptions(decoded map[string]string) *option.TLSTricksOptions {
	trick := option.TLSTricksOptions{}
	if decoded["mc"] == "1" {
		trick.MixedCaseSNI = true
	}
	trick.PaddingMode = decoded["padmode"]
	trick.PaddingSNI = decoded["padsni"]
	trick.PaddingSize = decoded["padsize"]

	if !trick.MixedCaseSNI && trick.PaddingMode == "" && trick.PaddingSNI == "" && trick.PaddingSize == "" {
		return nil
	}
	return &trick
}
func getFragmentOptions(decoded map[string]string) option.TLSFragmentOptions {
	trick := option.TLSFragmentOptions{}
	fragment := decoded["fragment"]
	if fragment != "" {
		splt := strings.Split(fragment, ",")
		if len(splt) > 2 {
			if splt[0] == "tlshello" {
				trick.Size = splt[1]
				trick.Sleep = splt[2]
			} else {
				trick.Size = splt[0]
				trick.Sleep = splt[1]
			}
		}
	} else {
		trick.Size = decoded["fgsize"]
		trick.Sleep = decoded["fgsleep"]
	}
	if trick.Size != "" {
		trick.Enabled = true
	} else {
		trick.Enabled = false
	}

	return trick
}
func getMuxOptions(decoded map[string]string) *option.OutboundMultiplexOptions {
	mux := option.OutboundMultiplexOptions{}
	mux.Protocol = decoded["muxtype"]
	if mux.Protocol == "" {
		return nil
	}
	mux.Enabled = true
	mux.MaxConnections = toInt(decoded["muxmaxc"])
	// mux.MinStreams = toInt(decoded["muxsmin"])
	mux.MaxStreams = toInt(decoded["muxsmax"])
	mux.MinStreams = toInt(decoded["mux"])
	mux.Padding = decoded["muxpad"] == "true"

	if decoded["muxup"] != "" && decoded["muxdown"] != "" {
		mux.Brutal = &option.BrutalOptions{
			Enabled:  true,
			UpMbps:   toInt(decoded["muxup"]),
			DownMbps: toInt(decoded["muxdown"]),
		}
	}
	return &mux
}

// getTransport returns the name sing-box has for the transport of a link.
func getTransport(decoded map[string]string) string {
	net := strings.ToLower(firstOf(decoded, "net", "type"))
	switch net {
	case "", "raw", "none":
		return "tcp"
	case "h2":
		return "http"
	case "splithttp":
		return "xhttp"
	}
	return net
}

func getTransportOptions(decoded map[string]string) (*option.V2RayTransportOptions, error) {
	var transportOptions option.V2RayTransportOptions
	host, net, path := decoded["host"], getTransport(decoded), decoded["path"]
	if path == "" {
		path = decoded["servicename"]
	}
	// fmoption.Printf("\n\nheaderType:%s, net:%s, type:%s\n\n", decoded["headerType"], net, decoded["type"])
	if (decoded["type"] == "http" || decoded["headertype"] == "http") && net == "tcp" {
		net = "http"
	}

	switch net {
	case "tcp":
		return nil, nil
	case "http":
		transportOptions.Type = C.V2RayTransportTypeHTTP
		if decoded["security"] != "tls" {
			transportOptions.HTTPOptions.Method = "GET"
		}
		if host != "" {
			transportOptions.HTTPOptions.Host = strings.Split(host, ",")
		}
		httpPath := path
		if httpPath == "" {
			httpPath = "/"
		}
		transportOptions.HTTPOptions.Path = httpPath
	case "httpupgrade":
		decoded["alpn"] = "http/1.1"
		transportOptions.Type = C.V2RayTransportTypeHTTPUpgrade
		if host != "" {
			transportOptions.HTTPUpgradeOptions.Headers = badoption.HTTPHeader{"Host": {host}}
		}
		if path != "" {
			if !strings.HasPrefix(path, "/") {
				path = "/" + path
			}
			pathURL, err := url.Parse(path)
			if err != nil {
				return &option.V2RayTransportOptions{}, err
			}
			// pathQuery := pathURL.Query()
			// transportOptions.HTTPUpgradeOptions.MaxEarlyData = 0
			// transportOptions.HTTPUpgradeOptions.EarlyDataHeaderName = "Sec-WebSocket-Protocol"
			// maxEarlyDataString := pathQuery.Get("ed")
			// if maxEarlyDataString != "" {
			// 	maxEarlyDate, err := strconv.ParseUint(maxEarlyDataString, 10, 32)
			// 	if err == nil {
			// 		// transportOptions.HTTPUpgradeOptions.MaxEarlyData = uint32(maxEarlyDate)
			// 		pathQuery.Del("ed")
			// 		pathURL.RawQuery = pathQuery.Encode()
			// 	}
			// }
			transportOptions.HTTPUpgradeOptions.Path = pathURL.String()
		}
	case "ws":
		decoded["alpn"] = "http/1.1"

		transportOptions.Type = C.V2RayTransportTypeWebsocket
		if host != "" {
			transportOptions.WebsocketOptions.Headers = badoption.HTTPHeader{"Host": {host}}
		}
		if path != "" {
			if !strings.HasPrefix(path, "/") {
				path = "/" + path
			}
			pathURL, err := url.Parse(path)
			if err != nil {
				return &option.V2RayTransportOptions{}, err
			}
			pathQuery := pathURL.Query()
			transportOptions.WebsocketOptions.MaxEarlyData = 0
			transportOptions.WebsocketOptions.EarlyDataHeaderName = "Sec-WebSocket-Protocol"
			maxEarlyDataString := pathQuery.Get("ed")
			if maxEarlyDataString != "" {
				maxEarlyDate, err := strconv.ParseUint(maxEarlyDataString, 10, 32)
				if err == nil {
					transportOptions.WebsocketOptions.MaxEarlyData = uint32(maxEarlyDate)
					pathQuery.Del("ed")
					pathURL.RawQuery = pathQuery.Encode()
				}
			}
			transportOptions.WebsocketOptions.Path = pathURL.String()
		}
	case "grpc":
		decoded["alpn"] = "h2"
		transportOptions.Type = C.V2RayTransportTypeGRPC
		transportOptions.GRPCOptions = option.V2RayGRPCOptions{
			ServiceName:         path,
			IdleTimeout:         badoption.Duration(15 * time.Second),
			PingTimeout:         badoption.Duration(15 * time.Second),
			PermitWithoutStream: false,
		}
	case "quic":
		decoded["alpn"] = "h3"
		transportOptions.Type = C.V2RayTransportTypeQUIC

	case "xhttp":
		transportOptions.Type = C.V2RayTransportTypeXHTTP
		xhttpOptions, err := getXHTTPOptions(decoded, host, path)
		if err != nil {
			return nil, err
		}
		transportOptions.XHTTPOptions = *xhttpOptions

	default:
		return nil, E.New("unknown transport type: " + net)
	}

	return &transportOptions, nil
}

// isHTTP3 reports whether xhttp goes over QUIC: as in Xray, if nothing else is
// offered.
func isHTTP3(alpn []string) bool {
	return len(alpn) == 1 && alpn[0] == "h3"
}

func getDialerOptions(decoded map[string]string) option.DialerOptions {
	// fragment := getFragmentOptions(decoded)
	return T.DialerOptions{
		// TCPFastOpen: !fragment.Enabled,
		// TLSFragment: fragment,
	}
}

func decodeBase64IfNeeded(b64string string) (string, error) {

	decodedBytes, err := decodeBase64FaultTolerant(b64string)

	if err != nil {
		return b64string, err
	}

	return string(decodedBytes), nil
}

func toInt(s string) int {
	i, _ := strconv.Atoi(s)
	return i
}

func toBool(s string, def bool) bool {
	switch strings.ToLower(s) {
	case "true":
		return true
	case "1":
		return true
	case "yes":
		return true
	case "on":
		return true
	case "false":
		return false
	case "0":
		return false
	case "no":
		return false
	case "off":
		return false
	default:
		return def
	}
}
func toIntN(s string) *int {
	i, err := strconv.Atoi(s)
	if err != nil {
		return nil
	}
	return &i
}

func toFloatN(s string) *float64 {
	i, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return nil
	}
	return &i
}
func toUInt16(s string, defaultPort uint16) uint16 {
	val, err := strconv.ParseInt(s, 10, 17)
	if err != nil {
		// fmoption.Printf("err %v", err)
		// handle the error appropriately; here we return 0
		return defaultPort
	}
	return uint16(val)
}

func toInt16(s string, defaultPort int16) int16 {
	val, err := strconv.ParseInt(s, 10, 17)
	if err != nil {
		// fmoption.Printf("err %v", err)
		// handle the error appropriately; here we return 0
		return defaultPort
	}
	return int16(val)
}

func isIPOnly(s string) bool {
	return net.ParseIP(s) != nil
}

func getOneOf(dic map[string]string, headers ...string) (string, error) {
	for _, h := range headers {
		if str, ok := dic[h]; ok {
			return str, nil
		}
	}
	return "", fmt.Errorf("not found")
}

func getOneOfN(dic map[string]string, defaultval string, headers ...string) string {
	for _, h := range headers {
		if str, ok := dic[normalizeStr(h)]; ok {
			return str
		}
	}
	return defaultval
}
