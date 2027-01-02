package libbox

// QA-only synchronous admission retirement. Never reuse this binding in a
// production APK.
func (s *CommandServer) VentoQARetireScope() error {
	return s.StartedService.VentoQARetireScope()
}
