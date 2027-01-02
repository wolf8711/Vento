"""QA trace only: no selection/timing or admission logic is changed."""
from pathlib import Path
import subprocess

def replace(path,old,new):
 p=Path(path);s=p.read_text();assert s.count(old)==1,(path,old,s.count(old));p.write_text(s.replace(old,new))
for path in ('common/urltest/urltest.go','protocol/group/urltest.go','protocol/group/urltest_ordered_lx.go','protocol/group/urltest_runs_lx.go'):
 assert subprocess.check_output(['git','rev-parse','HEAD:'+path],text=True).strip()=={'common/urltest/urltest.go':'f511464bb13a61b0962a253b31770c03529d704c','protocol/group/urltest.go':'f9bd630c9cd38bd014e7a0ab46f6956571decc80','protocol/group/urltest_ordered_lx.go':'e1cbbe312dfe5a0e1390c722a1e4035b12d11126','protocol/group/urltest_runs_lx.go':'1aa8f4243c334c83396343eca896c8f4bfa07986'}[path],path
replace('adapter/vento_qa_selection.go','dnsGrant *ventoQADNSGrant','dnsGrant *ventoQADNSGrant\n qaTraceMu sync.Mutex\n qaTrace []string\n qaTraceDropped int')
p='common/urltest/urltest.go'
replace(p,'start := time.Now()','start := time.Now()\n traceStart := start\n adapter.VentoQAProbeTrace(ctx,"probe_start",detour,0,nil)\n defer func(){adapter.VentoQAProbeTrace(ctx,"probe_done",detour,time.Since(traceStart),err)}()')
replace(p,'if err != nil {\n\t\treturn\n\t}\n\tdefer instance.Close()','adapter.VentoQAProbeTrace(ctx,"probe_dial",detour,time.Since(traceStart),err)\n if err != nil {\n\t\treturn\n\t}\n\tdefer instance.Close()')
replace(p,'resp, err := client.Do(req.WithContext(ctx))','resp, err := client.Do(req.WithContext(ctx))\n adapter.VentoQAProbeTrace(ctx,"probe_http",detour,time.Since(traceStart),err)')
p='protocol/group/urltest.go'
replace(p,'func (s *URLTest) InterfaceUpdated(ctx context.Context) {','func (s *URLTest) InterfaceUpdated(ctx context.Context) {\n adapter.VentoQATrace(s.ctx,"interface_updated",s.Tag(),0,ctx.Err())')
replace(p,'func (g *URLTestGroup) PostStart() {','func (g *URLTestGroup) PostStart() {\n adapter.VentoQATrace(g.ctx,"post_start",g.groupTag,0,nil)')
p='protocol/group/urltest_ordered_lx.go'
replace(p,'count := len(g.outbounds)','adapter.VentoQATrace(g.ctx,"ordered_run",current.Tag(),0,ctx.Err())\n count := len(g.outbounds)')
replace(p,'member := g.outbounds[index]\n\t\tstartedAt[index] = now','member := g.outbounds[index]\n adapter.VentoQATrace(g.ctx,"ordered_launch",member.Tag(),index,ctx.Err())\n\t\tstartedAt[index] = now')
replace(p,'answers <- answer{index, probeCtx.Err() == nil && p.alive(member)}','alive := probeCtx.Err() == nil && p.alive(member)\n value := 0; if alive {value=1}\n adapter.VentoQATrace(g.ctx,"ordered_answer",member.Tag(),value,probeCtx.Err())\n answers <- answer{index, alive}')
replace(p,'g := p.g\n\tg.updateAccess.Lock()','g := p.g\n adapter.VentoQATrace(g.ctx,"ordered_move",member.Tag(),0,nil)\n\tg.updateAccess.Lock()')
replace(p,'current := p.current()\n\tp.g.traceGroup(ctx, network, current, "")','current := p.current()\n if current!=nil {adapter.VentoQATrace(p.g.ctx,"ordered_pick",current.Tag(),0,ctx.Err())}\n\tp.g.traceGroup(ctx, network, current, "")')
p='protocol/group/urltest_runs_lx.go'
replace(p,'result, err := g.urlTest(ctx, force)','value:=0;if force{value=1}; adapter.VentoQATrace(g.ctx,"run_start",g.groupTag,value,ctx.Err())\n result, err := g.urlTest(ctx, force)\n adapter.VentoQATrace(g.ctx,"run_end",g.groupTag,len(result),err)')
print('scoped native trace hooks applied')
