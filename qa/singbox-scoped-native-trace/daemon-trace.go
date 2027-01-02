package daemon

// QA-only readback. The scope was created by this command server and cannot
// be supplied by a caller. The trace has no endpoints or credentials.
func (s *StartedService) VentoQAScopedTrace() (string, error) {
	q := s.ventoQA
	if q == nil || q.scope == nil {
		return "", errVentoQALifecycle
	}
	return q.scope.VentoQATraceText(), nil
}
