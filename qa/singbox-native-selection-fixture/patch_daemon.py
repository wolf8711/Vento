from pathlib import Path
import subprocess
def pinned(path, sha):
    assert subprocess.check_output(['git','hash-object', path],text=True).strip()==sha, path
    return Path(path)
def once(s, old, new):
    assert s.count(old)==1, (old,s.count(old))
    return s.replace(old,new)
p=pinned('daemon/started_service.go','14a4cc259c1c835a83f47fa159f632a5f75dd1c6')
s=p.read_text()
s=once(s,'type StartedService struct {','type StartedService struct {\n\tventoQA *ventoQALifecycle // disposable fixture only')
s=once(s,'func (s *StartedService) StartOrReloadService(ctx context.Context, profileContent string, options *OverrideOptions) error {','func (s *StartedService) ventoQAStartOrReloadOriginal(ctx context.Context, profileContent string, options *OverrideOptions) error {')
s=once(s,'func (s *StartedService) CloseService() error {','func (s *StartedService) ventoQACloseServiceOriginal() error {')
s=once(s,'func (s *StartedService) Close() {','func (s *StartedService) Close() {\n\tif s.ventoQA != nil { _ = s.CloseService() }')
# Record actual close error only for scoped witnesses. Ordinary behavior unchanged.
old='\t\t_ = instance.Close()'
assert s.count(old)==3,s.count(old)
s=s.replace(old,'\t\tcloseErr := instance.Close()\n\t\tif s.ventoQA != nil { s.ventoQA.recordClose(closeErr) }')
# Directly stop a late-created instance before START if its immutable owner is retired.
s=once(s,'\tinstance.urlTestHistoryStorage.AddUpdateHook(s.urlTestSubscriber)','\tif s.ventoQA != nil && s.ventoQA.beforePublish != nil { s.ventoQA.beforePublish() }\n\tif s.ventoQA != nil && s.ventoQA.owner.Err() != nil {\n\t\tcloseErr := instance.Close()\n\t\ts.ventoQA.recordClose(closeErr)\n\t\ts.serviceAccess.Lock()\n\t\ts.updateStatusError(errVentoQALifecycle)\n\t\ts.serviceAccess.Unlock()\n\t\treturn errVentoQALifecycle\n\t}\n\tinstance.urlTestHistoryStorage.AddUpdateHook(s.urlTestSubscriber)')
# If the interrupted upstream start returns nil, the wrapper must still fail
# closed rather than report success; owner cancellation is a distinct check.
p.write_text(s)
p=pinned('daemon/instance.go','1f1bb3409989717e43e7a55ab2ac176d089f5cf7')
s=p.read_text()
s=once(s,'func (s *StartedService) CheckConfig(ctx context.Context, configContent string) error {','func (s *StartedService) CheckConfig(ctx context.Context, configContent string) error {\n\tif s.ventoQA != nil || adapter.VentoQAHasScope(s.ctx) { return errVentoQALifecycle }')
p.write_text(s)
