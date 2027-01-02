"""QA-only patch on exact pinned upstream, after existing isolated scope hooks."""
from pathlib import Path
import subprocess
expected={
    'protocol/group/urltest.go':'f9bd630c9cd38bd014e7a0ab46f6956571decc80',
    'protocol/group/urltest_runs_lx.go':'1aa8f4243c334c83396343eca896c8f4bfa07986',
    'common/urltest/urltest.go':'f511464bb13a61b0962a253b31770c03529d704c',
}
for path,sha in expected.items():
    assert subprocess.check_output(['git','rev-parse','HEAD:'+path],text=True).strip()==sha,path
def replace(path,old,new):
    p=Path(path);s=p.read_text();assert s.count(old)==1,(path,old,s.count(old));p.write_text(s.replace(old,new))
p='protocol/group/urltest.go'
replace(p,'type URLTestGroup struct {','type URLTestGroup struct {\n\tventoQAHealthOwner adapter.Outbound')
replace(p,'s.group = group','group.ventoQAHealthOwner = s\n\t\ts.group = group')
p='protocol/group/urltest_runs_lx.go'
sig='func (g *URLTestGroup) runLx(ctx context.Context, force bool) (map[string]uint16, error) {'
replace(p,sig,sig+'''
    var healthErr error
    ctx, healthErr = adapter.VentoQABindHealthRun(g.ctx, ctx, g.ventoQAHealthOwner, g.link)
    if healthErr != nil { return nil, healthErr }
''')
p='common/urltest/urltest.go'
replace(p,'detour.DialContext(ctx, "tcp", M.ParseSocksaddrHostPortStr(hostname, port))','adapter.VentoQAHealthDial(ctx, link, detour, "tcp", M.ParseSocksaddrHostPortStr(hostname, port))')
print('QA URLTest health root and central dial bound on exact pinned source')
