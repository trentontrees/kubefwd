package fwddaemon

// ProtocolVersion is bumped when request/response shapes change.
const ProtocolVersion = 2

// Request is a single JSON object per line (newline-delimited JSON).
type Request struct {
	Action string `json:"action"`
	// ProtocolVersion lets the daemon reject unknown clients.
	Version int `json:"version,omitempty"`

	// ADD_ALIAS, REMOVE_ALIAS
	IP string `json:"ip,omitempty"`

	// HOSTS_SAVE — write canonical hosts file contents produced by txeh Save (validated server-side).
	HostsPath string `json:"hostsPath,omitempty"`
	// HostsContentBase64 is raw file bytes, base64-encoded.
	HostsContentBase64 string `json:"hostsContentBase64,omitempty"`

	// ADD_RDR, REMOVE_RDR — darwin only; daemon installs pf rdr redirects so the
	// unprivileged client can serve traffic for low service ports via a high listener.
	Proto    string `json:"proto,omitempty"`
	FromIP   string `json:"fromIP,omitempty"`
	FromPort int    `json:"fromPort,omitempty"`
	ToIP     string `json:"toIP,omitempty"`
	ToPort   int    `json:"toPort,omitempty"`
}

// Response is one JSON object per line.
type Response struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}
