from pathlib import Path
import subprocess
p=Path('experimental/libbox/command_server.go')
assert subprocess.check_output(['git','hash-object',str(p)],text=True).strip()=='e08d81998c7581eb407eafd2894ba480cc636df8'
s=p.read_text()
def once(old,new):
 global s
 assert s.count(old)==1,(old,s.count(old))
 s=s.replace(old,new)
once('type CommandServer struct {','type CommandServer struct {\n\tventoQAScoped bool // disposable source QA only')
once('func NewCommandServer(handler CommandServerHandler, platformInterface PlatformInterface) (*CommandServer, error) {','''func NewCommandServer(handler CommandServerHandler, platformInterface PlatformInterface) (*CommandServer, error) {
 return newCommandServerVentoQA(handler, platformInterface, nil)
}

func newCommandServerVentoQA(handler CommandServerHandler, platformInterface PlatformInterface, scopedFactory func(daemon.ServiceOptions) (*daemon.StartedService, error)) (*CommandServer, error) {''')
once('server.StartedService = daemon.NewStartedService(daemon.ServiceOptions{','options := daemon.ServiceOptions{')
once('\n\t})\n\toomRecorder :=','''
 }
 if scopedFactory == nil {
  server.StartedService = daemon.NewStartedService(options)
 } else {
  scopedService, err := scopedFactory(options)
  if err != nil { powerManager.Close(); return nil, err }
  server.StartedService = scopedService
  server.ventoQAScoped = true
 }
 oomRecorder :=''')
once('func (s *CommandServer) StartOrReloadService(configContent string, options *OverrideOptions) error {','''func (s *CommandServer) StartOrReloadService(configContent string, options *OverrideOptions) error {
 if s.ventoQAScoped {
  // A scoped owner is single-use, with no mutable override or global
  // configuration snapshot publication prior to daemon admission.
  if options != nil { return E.New("vento QA: scoped command overrides denied") }
  return s.StartedService.StartOrReloadService(s.ctx, configContent, nil)
 }''')
p.write_text(s)
