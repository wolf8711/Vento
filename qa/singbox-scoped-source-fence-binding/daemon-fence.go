package daemon

// VentoQARetireScope fences admission on this command server before a caller
// publishes a catalog mutation. This QA-only entry point neither joins Box
// shutdown nor calls the Android engine lifecycle lock. Retire also closes
// registered native flows synchronously. A later owner stop remains mandatory.
func (s *StartedService) VentoQARetireScope() error {
	q := s.ventoQA
	if q == nil || q.scope == nil {
		return errVentoQALifecycle
	}
	q.retire()
	return nil
}
