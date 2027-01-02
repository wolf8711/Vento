package daemon

// Only copied into the disposable QA checkout; not part of the production AAR.
import "github.com/sagernet/sing-box/adapter"

func NewVentoQACommandScopedService(options ServiceOptions, digest [32]byte, paths [][]adapter.VentoTestMember) (*StartedService, error) {
	return newVentoQAScopedService(options, ventoQAPlan{Version: 1, Digest: digest, Paths: paths})
}
