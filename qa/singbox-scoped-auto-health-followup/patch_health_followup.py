"""Close all known native health dial entrypoints, not only startup."""
from pathlib import Path
import subprocess
expected={
 'protocol/group/urltest_hooks_lx.go':'ee0a826248e81666547b7efd91d32913de7b54a8',
 'protocol/group/urltest_rr_heal_lx.go':'534301446552ce49fc6c514ce2247eec2fc5ae5a',
 'protocol/group/urltest_hold_lx.go':'ec99ceb55e464695b50043681ad7464001577dca',
 'protocol/group/urltest.go':'f9bd630c9cd38bd014e7a0ab46f6956571decc80',
 'protocol/group/urltest_runs_lx.go':'1aa8f4243c334c83396343eca896c8f4bfa07986',
 'daemon/started_service.go':'14a4cc259c1c835a83f47fa159f632a5f75dd1c6',
}
for path,sha in expected.items():
 assert subprocess.check_output(['git','rev-parse','HEAD:'+path],text=True).strip()==sha,path
def replace(path,old,new):
 p=Path(path);s=p.read_text();assert s.count(old)==1,(path,old,s.count(old));p.write_text(s.replace(old,new))
for path,sig in [
 ('protocol/group/urltest_hooks_lx.go','func (g *URLTestGroup) testNodes(ctx context.Context, outbounds []adapter.Outbound, force bool) map[string]uint16 {'),
 ('protocol/group/urltest_hold_lx.go','func (g *URLTestGroup) probeNow(ctx context.Context, members ...adapter.Outbound) map[string]uint16 {'),
]:
 replace(path,sig,sig+'''
    var healthErr error
    ctx, healthErr = adapter.VentoQABindHealthRun(g.ctx, ctx, g.ventoQAHealthOwner, g.link)
    if healthErr != nil { return nil }
''')
p='protocol/group/urltest_rr_heal_lx.go'
old='\tif result.leaf == "" {'
replace(p,old,'''    ctx, healthErr := adapter.VentoQABindHealthRun(g.ctx, ctx, g.ventoQAHealthOwner, g.link)
    if healthErr != nil { result.err=healthErr; return result }
'''+old)
for path in ('protocol/group/urltest.go','protocol/group/urltest_runs_lx.go'):
 old='if testResult.err != nil {'
 replace(path,old,'''if adapter.VentoQAAdmissionCancelled(b.ctx, testResult.err) { return nil, nil }
                '''+old)
p='protocol/group/urltest.go'
replace(p,'\tb.Wait()\n\thistory.UpdateURLTestHistory', '\tb.Wait()\n\tif adapter.VentoQAAdmissionCancelled(ctx,nil) { return make(map[string]uint16) }\n\thistory.UpdateURLTestHistory')
p='daemon/started_service.go'
old='urlTest, isURLTest := outbound.(*group.URLTest)'
replace(p,old,old+'''
    // A scoped member may not start an independent default-URL ping.
    if adapter.VentoQAHasScope(boxService.ctx) && !isURLTest {
        return nil, adapter.ErrVentoTestSelectionDenied
    }
''')
print('QA health direct, nested and stale entrypoints bound')
