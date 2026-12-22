package ray2sing

import (
	"strconv"
	"strings"

	T "github.com/sagernet/sing-box/option"
)

func HysteriaSingbox(hysteriaURL string) (*T.Outbound, error) {
	u, err := ParseUrl(hysteriaURL, 443)
	if err != nil {
		return nil, err
	}
	SNI := firstOf(u.Params, "peer", "sni")
	opts := T.HysteriaOutboundOptions{
		ServerOptions: u.GetServerOption(),
		ServerPorts:   getPortRanges(u.Params["mport"]),
		OutboundTLSOptionsContainer: T.OutboundTLSOptionsContainer{
			TLS: &T.OutboundTLSOptions{
				Enabled:    true,
				DisableSNI: isIPOnly(SNI),
				ServerName: SNI,
				Insecure:   isInsecure(u.Params),
			},
		},
	}
	if alpn := u.Params["alpn"]; alpn != "" {
		opts.TLS.ALPN = strings.Split(alpn, ",")
	}
	singOut := &T.Outbound{
		Type:    u.Scheme,
		Tag:     u.Name,
		Options: &opts,
	}

	opts.AuthString = u.Params["auth"]

	// sing-box refuses a node that does not say how fast the line is.
	opts.UpMbps, opts.DownMbps = 10, 50
	if upMbps, err := strconv.Atoi(u.Params["upmbps"]); err == nil && upMbps > 0 {
		opts.UpMbps = upMbps
	}
	if downMbps, err := strconv.Atoi(u.Params["downmbps"]); err == nil && downMbps > 0 {
		opts.DownMbps = downMbps
	}

	opts.Obfs = u.Params["obfsparam"]
	// opts.TurnRelay, err = u.GetRelayOptions()
	return singOut, nil
}
