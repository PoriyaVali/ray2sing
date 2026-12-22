package ray2sing

import (
	"fmt"
	"strconv"
	"strings"

	T "github.com/sagernet/sing-box/option"

	"encoding/json"
)

func decodeVmess(vmessConfig string) (map[string]string, error) {
	_, vmessData, _ := strings.Cut(vmessConfig, "://")
	vmessData, _, _ = strings.Cut(vmessData, "#")
	decodedData, err := decodeBase64FaultTolerant(vmessData)
	if err != nil {
		// Xray's form of a link, the same for VMess and VLESS.
		u, urlErr := ParseUrl(vmessConfig, 443)
		if urlErr != nil || u.Username == "" {
			return nil, err
		}
		decoded := u.Params
		decoded["ps"] = u.Name
		decoded["id"] = u.Username
		decoded["add"] = u.Hostname
		decoded["port"] = strconv.Itoa(int(u.Port))
		decoded["scy"] = decoded["encryption"]
		return decoded, nil
	}
	var data map[string]interface{}
	err = json.Unmarshal([]byte(decodedData), &data)
	if err != nil {
		return nil, err
	}
	strdata := convertToStrings(data)
	return strdata, nil
}

func convertToStrings(data map[string]interface{}) map[string]string {
	stringMap := make(map[string]string)
	for key, value := range data {
		key = normalizeStr(key)
		switch v := value.(type) {
		case string:
			stringMap[key] = v
		case float64:
			stringMap[key] = strconv.Itoa(int(v))
		// case map[string]interface{}:
		// 	stringMap[key] = convertToStrings(v)
		case nil:
		default:
			stringMap[key] = fmt.Sprintf("%v", v)
		}
	}
	return stringMap

}

func VmessSingbox(vmessURL string) (*T.Outbound, error) {
	decoded, err := decodeVmess(vmessURL)
	if err != nil {
		return nil, err
	}

	port := toUInt16(decoded["port"], 443)
	transportOptions, err := getTransportOptions(decoded)
	if err != nil {
		return nil, err
	}
	security := strings.ToLower(decoded["scy"])
	switch security {
	case "none", "zero", "aes-128-cfb", "aes-128-gcm", "chacha20-poly1305":
	default:
		security = "auto"
	}
	return &T.Outbound{
		Tag:  decoded["ps"],
		Type: "vmess",
		Options: &T.VMessOutboundOptions{
			DialerOptions: getDialerOptions(decoded),
			ServerOptions: T.ServerOptions{
				Server:     decoded["add"],
				ServerPort: port,
			},
			UUID:                        decoded["id"],
			Security:                    security,
			AlterId:                     toInt(decoded["aid"]),
			GlobalPadding:               false,
			AuthenticatedLength:         true,
			PacketEncoding:              getPacketEncoding(decoded),
			OutboundTLSOptionsContainer: getTLSOptions(decoded),
			Transport:                   transportOptions,
			Multiplex:                   getMuxOptions(decoded),
		},
	}, nil
}
