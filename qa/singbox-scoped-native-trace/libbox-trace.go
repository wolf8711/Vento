package libbox

func (s *CommandServer) VentoQAScopedTrace() (string, error) {
	return s.StartedService.VentoQAScopedTrace()
}
