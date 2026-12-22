package ray2sing

import (
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	T "github.com/sagernet/sing-box/option"
)

// HysteriaURLData holds the parsed data from a Hysteria URL.
type UrlSchema struct {
	Scheme   string
	Username string
	Password string
	Hostname string
	Port     uint16
	Name     string
	Params   map[string]string
}

func (u UrlSchema) GetServerOption() T.ServerOptions {
	return T.ServerOptions{
		Server:     u.Hostname,
		ServerPort: u.Port,
	}
}

// func (u UrlSchema) GetRelayOptions() (*T.TurnRelayOptions, error) {
// 	return ParseTurnURL(u.Params["relay"])
// }

// parseHysteria2 parses a given URL and returns a HysteriaURLData struct.
func ParseUrl(inputURL string, defaultPort uint16) (*UrlSchema, error) {
	// The name is whatever somebody typed. It is no reason to refuse the link.
	inputURL, name, _ := strings.Cut(inputURL, "#")
	if unescaped, err := url.PathUnescape(name); err == nil {
		name = unescaped
	}
	parsedURL, err := url.Parse(inputURL)
	if err != nil {
		return nil, err
	}
	port := toUInt16(parsedURL.Port(), defaultPort)

	data := &UrlSchema{
		Scheme:   parsedURL.Scheme,
		Username: parsedURL.User.Username(),
		Password: getPassword(parsedURL),
		Hostname: parsedURL.Hostname(),
		Port:     port,
		Name:     name,
		Params:   make(map[string]string),
	}
	for key, values := range parsedURL.Query() {
		data.Params[normalizeStr(key)] = strings.Join(values, ",")
	}

	return data, nil
}

// normalizeStr makes one name of the ways a parameter is written, such as
// allowInsecure, allow_insecure and allow-insecure: allowinsecure.
func normalizeStr(ss string) string {
	s := strings.ToLower(strings.TrimSpace(ss))
	for _, r := range []string{"_", "-"} {
		s = strings.ReplaceAll(s, r, "")
	}
	return s
}

// firstOf returns the first of the parameters that is set.
func firstOf(params map[string]string, names ...string) string {
	for _, name := range names {
		if value := params[name]; value != "" {
			return value
		}
	}
	return ""
}

// firstHost returns the first of the hosts a transport is given.
func firstHost(params map[string]string) string {
	host, _, _ := strings.Cut(params["host"], ",")
	return strings.TrimSpace(host)
}

// isInsecure reports whether a link has the certificate not verified.
func isInsecure(params map[string]string) bool {
	return toBool(params["insecure"], false) || toBool(params["allowinsecure"], false)
}

func getPassword(u *url.URL) string {
	if password, ok := u.User.Password(); ok {
		return password
	}
	return ""
}

// ParseProxyUrl parses the URL of a SOCKS or HTTP proxy, in which user:password
// may be in base64.
func ParseProxyUrl(inputURL string) (*UrlSchema, error) {
	data, err := ParseUrl(inputURL, 0)
	if err != nil {
		return nil, err
	}
	if data.Password == "" {
		userInfo, err := decodeBase64FaultTolerant(data.Username)
		if err == nil && isPrintable(userInfo) && strings.Contains(userInfo, ":") {
			data.Username, data.Password, _ = strings.Cut(userInfo, ":")
		}
	}
	return data, nil
}

func isPrintable(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}
