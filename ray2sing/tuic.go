package ray2sing

import (
	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"strings"
	"time"
)

func TuicSingbox(tuicUrl string) (*T.Outbound, error) {
	u, err := ParseUrl(tuicUrl, 443)
	if err != nil {
		return nil, err
	}
	decoded := u.Params
	alpn := []string{"h3"}
	if decoded["alpn"] != "" {
		alpn = strings.Split(decoded["alpn"], ",")
	}
	congestionControl := strings.ToLower(decoded["congestioncontrol"])
	switch congestionControl {
	case "cubic", "new_reno", "bbr":
	default:
		congestionControl = "" // there are no others
	}
	// turnRelay, err := ParseTurnURL(decoded["relay"])
	// if err != nil {
	// 	return nil, err
	// }
	result := T.Outbound{
		Type: "tuic",
		Tag:  u.Name,
		Options: &T.TUICOutboundOptions{
			ServerOptions:     u.GetServerOption(),
			UUID:              u.Username,
			Password:          u.Password,
			CongestionControl: congestionControl,
			UDPRelayMode:      decoded["udprelaymode"],
			ZeroRTTHandshake:  false,
			Heartbeat:         badoption.Duration(10 * time.Second),
			OutboundTLSOptionsContainer: T.OutboundTLSOptionsContainer{
				TLS: &T.OutboundTLSOptions{
					Enabled:    true,
					DisableSNI: decoded["sni"] == "" || decoded["disablesni"] == "1",
					ServerName: decoded["sni"],
					Insecure:   isInsecure(decoded),
					ALPN:       alpn,
					ECH:        getECHOptions(decoded),
				},
			},
			// TurnRelay: turnRelay,
		},
	}

	return &result, nil
}
