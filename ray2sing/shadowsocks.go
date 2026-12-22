package ray2sing

import (
	"net/url"
	"strings"

	T "github.com/sagernet/sing-box/option"
)

func ShadowsocksSingbox(shadowsocksUrl string) (*T.Outbound, error) {
	u, err := parseShadowsocks(shadowsocksUrl)
	if err != nil {
		return nil, err
	}

	method := strings.ToLower(u.Username)
	switch method { // names that Xray has as well
	case "chacha20-poly1305", "xchacha20-poly1305":
		method = strings.Replace(method, "-", "-ietf-", 1)
	case "plain":
		method = "none"
	}

	plugin, pluginOptions, _ := strings.Cut(u.Params["plugin"], ";")
	if plugin == "simple-obfs" {
		plugin = "obfs-local"
	}
	if pluginOptions == "" {
		pluginOptions = u.Params["pluginopts"]
	}

	result := T.Outbound{
		Type: "shadowsocks",
		Tag:  u.Name,
		Options: &T.ShadowsocksOutboundOptions{
			ServerOptions: u.GetServerOption(),
			Method:        method,
			Password:      u.Password,
			Plugin:        plugin,
			PluginOptions: pluginOptions,
		},
	}

	return &result, nil
}

// parseShadowsocks reads the forms there are of a link, and returns the method
// as the username:
//
//	ss://method:password@server:port (2022-blake3)
//	ss://BASE64(method:password)@server:port (SIP002)
//	ss://BASE64(method:password@server:port) (before that)
//
// The base64 may hold a slash, with which a URL would end there, and the
// password colons: it is of two keys if a 2022-blake3 server has several users.
func parseShadowsocks(link string) (*UrlSchema, error) {
	link, name, _ := strings.Cut(link, "#")
	scheme, body, _ := strings.Cut(link, "://")
	body, query, _ := strings.Cut(body, "?")
	at := strings.LastIndex(body, "@")
	if at < 0 {
		if decoded, err := decodeBase64FaultTolerant(strings.TrimSuffix(body, "/")); err == nil {
			body = decoded
			at = strings.LastIndex(body, "@")
		}
	}
	u, err := ParseUrl(scheme+"://"+body[at+1:]+"?"+query+"#"+name, 443)
	if err != nil || at < 0 {
		return u, err
	}
	userInfo := body[:at]
	isPlain := strings.Contains(userInfo, ":")
	if unescaped, err := url.PathUnescape(userInfo); err == nil {
		userInfo = unescaped
	}
	if !isPlain {
		if decoded, err := decodeBase64FaultTolerant(userInfo); err == nil {
			userInfo = decoded
		}
	}
	var hasPassword bool
	u.Username, u.Password, hasPassword = strings.Cut(userInfo, ":")
	if !hasPassword {
		u.Username, u.Password = "none", userInfo
	}
	return u, nil
}
