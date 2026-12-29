"""Wait for actual host close records; never synthesize a remote FIN.
The old direct connection may not deliver a FIN through lockdown. The bounded
fixture origin independently terminates at its 45-second read deadline.
"""
import json,sys,time
from pathlib import Path

def wait(path, seconds=52, quiet=1.5):
    until=time.monotonic()+seconds
    closed_since=None
    while time.monotonic()<until:
        try:rows=[json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        except (FileNotFoundError,json.JSONDecodeError):rows=[]
        accepts=[r['connection'] for r in rows if r['event']=='stream-accept']
        closes=[r['connection'] for r in rows if r['event']=='stream-close']
        if len(accepts)>4 or len(closes)>4:raise AssertionError('unexpected host connection')
        done=len(accepts)==len(closes)==4 and len(set(accepts))==4 and set(accepts)==set(closes)
        if done:
            if closed_since is None:closed_since=time.monotonic()
            if time.monotonic()-closed_since>=quiet:
                print('STREAM_DRAIN_COMPLETE actual_accepts=4 actual_closes=4');return
        else:closed_since=None
        time.sleep(.1)
    raise AssertionError('did not observe all four actual host closes')

if __name__=='__main__':wait(Path(sys.argv[1]))
