package ray2sing

import (
	"net/netip"
	"strconv"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
)

func convertRange(s string) T.WireGuardNoiseRange {
	r := T.WireGuardNoiseRange{}
	r.UnmarshalJSON([]byte(strconv.Quote(s)))
	return r
}
func getWireGuardNoise(d map[string]string, addDefault bool) T.WireGuardNoiseOptions {
	fake_packet_count := convertRange(getOneOfN(d, "", "ifp", "wnoisecount"))

	fake_packet_delay := convertRange(getOneOfN(d, "", "ifpd", "wnoisedelay"))

	fake_packet_size := convertRange(getOneOfN(d, "", "ifps", "wpayloadsize"))

	fake_packet_mode := d["ifpm"]
	if wnoise, ok := d["wnoise"]; ok {
		switch wnoise {
		case "quic":
			fake_packet_mode = "m4"
		}
	}
	if fake_packet_count.To == 0 && fake_packet_delay.To == 0 && fake_packet_size.To == 0 && fake_packet_mode == "" {
		if addDefault {
			return defaultWireguardNoiseOptions()
		}
		return T.WireGuardNoiseOptions{}
	}
	return T.WireGuardNoiseOptions{
		FakePacket: T.WireGuardFakePacketOptions{
			Enabled: true,
			Count:   fake_packet_count,
			Size:    fake_packet_size,
			Delay:   fake_packet_delay,
			Mode:    fake_packet_mode,
		},
	}
}

func defaultWireguardNoiseOptions() T.WireGuardNoiseOptions {
	return T.WireGuardNoiseOptions{
		FakePacket: T.WireGuardFakePacketOptions{
			Enabled: true,
			Count:   convertRange("2-10"),
			Size:    convertRange("30-50"),
			Delay:   convertRange("30-50"),
			Mode:    "m4",
		},
	}

}

// WireguardSingbox reads a WireGuard link. The private key is the username, or
// a parameter of its own.
func WireguardSingbox(link string) (*T.Endpoint, error) {
	u, err := ParseUrl(link, 0)
	if err != nil {
		return nil, err
	}
	key := func(names ...string) string {
		// A plus sign of the base64 may have become a space.
		return strings.ReplaceAll(firstOf(u.Params, names...), " ", "+")
	}
	peer := T.WireGuardPeer{
		Address:      u.Hostname,
		Port:         u.Port,
		PublicKey:    key("peerpublickey", "publickey", "peerpk", "pub"),
		PreSharedKey: key("presharedkey", "psk"),
		AllowedIPs:   badoption.Listable[netip.Prefix]{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
	}
	peer.PersistentKeepaliveInterval = toUInt16(firstOf(u.Params, "keepalive", "persistentkeepalive"), 0)
	if reserved := u.Params["reserved"]; reserved != "" {
		for _, part := range strings.Split(reserved, ",") {
			number, err := strconv.ParseUint(strings.TrimSpace(part), 10, 8)
			if err != nil {
				return nil, E.Cause(err, "parse reserved")
			}
			peer.Reserved = append(peer.Reserved, uint8(number))
		}
	}
	options := &T.WireGuardEndpointOptions{
		PrivateKey: u.Username,
		Workers:    toInt(u.Params["workers"]),
		MTU:        uint32(toInt(u.Params["mtu"])),
		Peers:      []T.WireGuardPeer{peer},
		Noise:      getWireGuardNoise(u.Params, false),
	}
	if options.PrivateKey == "" {
		options.PrivateKey = key("privatekey", "pk")
	}
	if options.PrivateKey == "" {
		return nil, E.New("missing private key")
	}
	for _, part := range strings.Split(firstOf(u.Params, "localaddress", "ip", "address"), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(part)
		if err != nil {
			address, addressErr := netip.ParseAddr(part)
			if addressErr != nil {
				return nil, E.Cause(err, "parse address")
			}
			prefix = netip.PrefixFrom(address, address.BitLen())
		}
		options.Address = append(options.Address, prefix)
	}
	return &T.Endpoint{
		Type:    C.TypeWireGuard,
		Tag:     u.Name,
		Options: options,
	}, nil
}
