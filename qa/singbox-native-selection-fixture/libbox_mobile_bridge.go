package libbox

// Disposable QA source only. This gomobile-compatible entry does not grant
// production authority; the platform app must construct and own the plan.
import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"unicode/utf8"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/daemon"
)

type ventoQAMobileMember struct {
	Tag         string `json:"tag"`
	Type        string `json:"type"`
	AllowDirect bool   `json:"allowDirect"`
}
type ventoQAMobilePlan struct {
	Version int                     `json:"version"`
	SHA256  string                  `json:"sha256"`
	Paths   [][]ventoQAMobileMember `json:"paths"`
}

var errVentoQAMobilePlan = errors.New("vento QA: invalid mobile scope")

func parseVentoQAMobilePlan(raw string) ([32]byte, [][]adapter.VentoTestMember, error) {
	var digest [32]byte
	if len(raw) == 0 || len(raw) > 512*1024 || !utf8.ValidString(raw) {
		return digest, nil, errVentoQAMobilePlan
	}
	var p ventoQAMobilePlan
	if json.Unmarshal([]byte(raw), &p) != nil || p.Version != 1 || len(p.Paths) == 0 || len(p.Paths) > 1024 || len(p.SHA256) != 64 {
		return digest, nil, errVentoQAMobilePlan
	}
	canonical, e := json.Marshal(p)
	if e != nil || string(canonical) != raw {
		return digest, nil, errVentoQAMobilePlan
	}
	bytes, e := hex.DecodeString(p.SHA256)
	if e != nil || hex.EncodeToString(bytes) != p.SHA256 {
		return digest, nil, errVentoQAMobilePlan
	}
	copy(digest[:], bytes)
	if digest == ([32]byte{}) {
		return digest, nil, errVentoQAMobilePlan
	}
	paths := make([][]adapter.VentoTestMember, len(p.Paths))
	for i, path := range p.Paths {
		if len(path) == 0 || len(path) > 16 {
			return digest, nil, errVentoQAMobilePlan
		}
		for _, m := range path {
			paths[i] = append(paths[i], adapter.VentoTestMember{Tag: m.Tag, Type: m.Type, AllowDirect: m.AllowDirect})
		}
	}
	return digest, paths, nil
}

// NewVentoQACommandServer is deliberately only compiled in disposable QA
// builds. The actual libbox platform wrapper, not the Linux config stub,
// supplies protected sockets, interface monitoring, and TUN callbacks.
func NewVentoQACommandServer(handler CommandServerHandler, platform PlatformInterface, plan string) (*CommandServer, error) {
	if handler == nil || platform == nil {
		return nil, errVentoQAMobilePlan
	}
	digest, paths, e := parseVentoQAMobilePlan(plan)
	if e != nil {
		return nil, e
	}
	return newCommandServerVentoQA(handler, platform, func(options daemon.ServiceOptions) (*daemon.StartedService, error) {
		return daemon.NewVentoQACommandScopedService(options, digest, paths)
	})
}
