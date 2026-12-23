package ray2sing

import (
	"encoding/json"
	"strings"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

type XHTTPExtra struct {
	option.V2RayXHTTPBaseOptions
	DownloadSettings *DownloadSettings `json:"downloadSettings,omitempty"`
}

// DownloadSettings are the streamSettings of an Xray config, for the way back.
type DownloadSettings struct {
	option.V2RayXHTTPBaseOptions
	Address           string         `json:"address,omitempty"`
	Port              int            `json:"port,omitempty"`
	Security          string         `json:"security,omitempty"`
	TLSSettings       *TLSConfig     `json:"tlsSettings"`
	REALITYSettings   *REALITYConfig `json:"realitySettings"`
	XHTTPSettings     *XHTTPSettings `json:"xhttpSettings"`
	SplitHTTPSettings *XHTTPSettings `json:"splithttpSettings"` // the name it had
}

type XHTTPSettings struct {
	option.V2RayXHTTPBaseOptions
	Extra *option.V2RayXHTTPBaseOptions `json:"extra"`
}

// getXHTTPOptions reads the settings of xhttp. As in Xray the host and the path
// are those outside of extra, if there are any.
func getXHTTPOptions(decoded map[string]string, host string, path string) (*option.V2RayXHTTPOptions, error) {
	options := &option.V2RayXHTTPOptions{Mode: getOneOfN(decoded, "auto", "mode")}
	if decoded["extra"] != "" {
		var extra XHTTPExtra
		if err := json.Unmarshal([]byte(decoded["extra"]), &extra); err != nil {
			return nil, E.Cause(err, "parse xhttp extra")
		}
		options.V2RayXHTTPBaseOptions = extra.V2RayXHTTPBaseOptions
		if extra.DownloadSettings != nil {
			options.Download = extra.DownloadSettings.build(path)
		}
	}
	if host != "" {
		options.Host = host
	}
	if path != "" {
		options.Path = path
	}
	return options, nil
}

func (s *DownloadSettings) build(uploadPath string) *option.V2RayXHTTPDownloadOptions {
	options := &option.V2RayXHTTPDownloadOptions{
		V2RayXHTTPBaseOptions: s.V2RayXHTTPBaseOptions,
		ServerOptions: option.ServerOptions{
			Server:     s.Address,
			ServerPort: uint16(s.Port),
		},
	}
	settings := s.XHTTPSettings
	if settings == nil {
		settings = s.SplitHTTPSettings
	}
	if settings != nil {
		options.V2RayXHTTPBaseOptions = settings.V2RayXHTTPBaseOptions
		if settings.Extra != nil {
			options.V2RayXHTTPBaseOptions = *settings.Extra
			options.Host, options.Path = settings.Host, settings.Path
		}
	}
	if options.Path == "" {
		options.Path = uploadPath
	}
	switch {
	case s.Security == "tls":
		options.TLS = &option.OutboundTLSOptions{Enabled: true}
		if tls := s.TLSSettings; tls != nil {
			options.TLS.ServerName = tls.ServerName
			options.TLS.Insecure = tls.Insecure
			options.TLS.ALPN = []string(tls.ALPN)
			options.TLS.UTLS = getUTLSOptions(tls.Fingerprint)
		}
		if options.TLS.ServerName == "" {
			options.TLS.ServerName = options.Host
		}
		if isHTTP3(options.TLS.ALPN) {
			options.TLS.UTLS = nil // it does not do QUIC
		}
	case s.Security == "reality" && s.REALITYSettings != nil:
		reality := s.REALITYSettings
		publicKey := reality.PublicKey
		if publicKey == "" {
			publicKey = reality.Password
		}
		options.TLS = &option.OutboundTLSOptions{
			Enabled:    true,
			ServerName: reality.ServerName,
			UTLS:       getUTLSOptions(reality.Fingerprint),
			Reality: &option.OutboundRealityOptions{
				Enabled:   true,
				PublicKey: publicKey,
				ShortID:   reality.ShortId,
			},
		}
	}
	return options
}

// stringList is a list, or its parts in one string.
type stringList []string

func (l *stringList) UnmarshalJSON(content []byte) error {
	var parts []string
	if err := json.Unmarshal(content, &parts); err != nil {
		var list string
		if err := json.Unmarshal(content, &list); err != nil {
			return err
		}
		parts = strings.Split(list, ",")
	}
	*l = parts
	return nil
}

type TLSConfig struct {
	Insecure bool `json:"allowInsecure"`
	// Certs                   []*TLSCertConfig `json:"certificates"`
	ServerName string     `json:"serverName"`
	ALPN       stringList `json:"alpn"`
	// EnableSessionResumption bool     `json:"enableSessionResumption"`
	// DisableSystemRoot       bool             `json:"disableSystemRoot"`
	// MinVersion string `json:"minVersion"`
	// MaxVersion string `json:"maxVersion"`
	// CipherSuites            string           `json:"cipherSuites"`
	Fingerprint      string `json:"fingerprint"`
	RejectUnknownSNI bool   `json:"rejectUnknownSni"`
	// PinnedPeerCertSha256    string           `json:"pinnedPeerCertSha256"`
	// CurvePreferences        *StringList      `json:"curvePreferences"`
	// MasterKeyLog            string           `json:"masterKeyLog"`
	// ServerNameToVerify      string           `json:"serverNameToVerify"`
	// VerifyPeerCertInNames   []string         `json:"verifyPeerCertInNames"`
	// ECHServerKeys           string           `json:"echServerKeys"`
	// ECHConfigList           string           `json:"echConfigList"`
	// ECHForceQuery           string           `json:"echForceQuery"`
	// ECHSocketSettings       *SocketConfig    `json:"echSockopt"`
}

type REALITYConfig struct {
	// MasterKeyLog string          `json:"masterKeyLog"`
	// Show         bool            `json:"show"`
	// Target       json.RawMessage `json:"target"`
	// Dest         json.RawMessage `json:"dest"`
	// Type         string   `json:"type"`
	// Xver         uint64   `json:"xver"`
	// ServerNames  []string `json:"serverNames"`
	// PrivateKey   string   `json:"privateKey"`
	// MinClientVer string   `json:"minClientVer"`
	// MaxClientVer string   `json:"maxClientVer"`
	// MaxTimeDiff  uint64   `json:"maxTimeDiff"`
	// ShortIds     []string `json:"shortIds"`
	// Mldsa65Seed  string   `json:"mldsa65Seed"`

	// LimitFallbackUpload   LimitFallback `json:"limitFallbackUpload"`
	// LimitFallbackDownload LimitFallback `json:"limitFallbackDownload"`

	Fingerprint string `json:"fingerprint"`
	ServerName  string `json:"serverName"`
	Password    string `json:"password"` // the name it has now
	PublicKey   string `json:"publicKey"`
	ShortId     string `json:"shortId"`
	// Mldsa65Verify string `json:"mldsa65Verify"`
	// SpiderX       string `json:"spiderX"`
}
