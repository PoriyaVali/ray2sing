package ray2sing

import (
	"strings"

	T "github.com/sagernet/sing-box/option"
)

// cutPorts takes a list of ports to hop between, such as 443,5000-6000, out of
// an address and leaves the first of them.
func cutPorts(link string) (string, string) {
	end := len(link)
	start := strings.Index(link, "://") + len("://")
	if i := strings.IndexAny(link[start:], "/?#"); i >= 0 {
		end = start + i
	}
	colon := strings.LastIndex(link[:end], ":")
	if colon < start {
		return link, ""
	}
	ports := link[colon+1 : end]
	first := strings.IndexAny(ports, ",-")
	if first < 0 || strings.Trim(ports, "0123456789,-") != "" {
		return link, ""
	}
	return link[:colon+1] + ports[:first] + link[end:], ports
}

// getPortRanges writes a list of ports the way sing-box does: 443:443, 5000:6000.
func getPortRanges(ports string) []string {
	var ranges []string
	for _, port := range strings.Split(ports, ",") {
		from, to, isRange := strings.Cut(strings.TrimSpace(port), "-")
		if !isRange {
			to = from
		}
		if toUInt16(from, 0) == 0 || toUInt16(to, 0) == 0 {
			continue
		}
		ranges = append(ranges, from+":"+to)
	}
	return ranges
}

func Hysteria2Singbox(hysteria2Url string) (*T.Outbound, error) {
	hysteria2Url, ports := cutPorts(hysteria2Url)
	u, err := ParseUrl(hysteria2Url, 443)
	if err != nil {
		return nil, err
	}
	decoded := u.Params
	if ports == "" {
		ports = firstOf(decoded, "mport", "ports")
	}
	var ObfsOpts *T.Hysteria2Obfs
	ObfsOpts = nil
	if obfs := decoded["obfs"]; obfs != "" && obfs != "none" {
		ObfsOpts = &T.Hysteria2Obfs{
			Type:     obfs,
			Password: decoded["obfspassword"],
		}
	}

	SNI := decoded["sni"]
	if SNI == "" {
		SNI = decoded["hostname"]
	}
	// turnRelay, err := u.GetRelayOptions()
	// if err != nil {
	// 	return nil, err
	// }
	pass := u.Username
	if u.Password != "" {
		pass += ":" + u.Password
	}
	result := T.Outbound{
		Type: "hysteria2",
		Tag:  u.Name,
		Options: &T.Hysteria2OutboundOptions{
			ServerOptions: u.GetServerOption(),
			ServerPorts:   getPortRanges(ports),
			Obfs:          ObfsOpts,
			Password:      pass,
			OutboundTLSOptionsContainer: T.OutboundTLSOptionsContainer{
				TLS: &T.OutboundTLSOptions{
					Enabled:    true,
					Insecure:   isInsecure(decoded),
					DisableSNI: isIPOnly(SNI),
					ServerName: SNI,
					ECH:        getECHOptions(decoded),
				},
			},
			// TurnRelay: turnRelay,
		},
	}

	return &result, nil
}
