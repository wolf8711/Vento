"""Preserve a completed scoped health result without granting stale writes."""
from pathlib import Path
import subprocess
p=Path("protocol/group/urltest.go")
assert subprocess.check_output(["git","rev-parse","HEAD:protocol/group/urltest.go"],text=True).strip()=="f9bd630c9cd38bd014e7a0ab46f6956571decc80"
s=p.read_text()
old="b, ctx := batch.New(ctx, batch.WithConcurrencyNum[any](10))"
assert s.count(old)==1
# sing/common/batch.Wait cancels the returned CHILD context even on success.
# The owner/caller context remains the lifetime authority after the batch ends.
s=s.replace(old,"ownerCtx := ctx\n\t"+old)
old="if adapter.VentoQAAdmissionCancelled(ctx,nil) { return make(map[string]uint16) }"
assert s.count(old)==1
s=s.replace(old,"if adapter.VentoQAAdmissionCancelled(ownerCtx,nil) { return make(map[string]uint16) }")
p.write_text(s)
print("QA health commit checks original owner context, not completed batch context")
