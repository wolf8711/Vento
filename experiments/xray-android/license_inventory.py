"""Evidence inventory, not an automatic legal determination."""
import hashlib, json, pathlib, re, sys
root=pathlib.Path(sys.argv[1])
def records(path):
    d=json.JSONDecoder()
    s=path.read_text()
    i=0
    while i<len(s):
        while i<len(s) and s[i].isspace(): i+=1
        if i==len(s): break
        obj,j=d.raw_decode(s,i); i=j
        yield obj
modules={m["Path"]:m for m in records(root/"module-metadata.log")}
pkgs=list(records(root/"arm64-packages.log"))
compiled={p["Module"]["Path"] for p in pkgs if p.get("Module")}
binary=set()
for line in (root/"arm64-buildinfo.log").read_text().splitlines():
    fields=line.strip().split()
    if fields and fields[0] in ("dep","mod") and len(fields)>1: binary.add(fields[1])
license_name=re.compile(r"^(licen[cs]e|copying|notice|copyright|unlicense|authors)([._ -].*)?$",re.I)
out=root/"license-evidence.log"
seen=set()
with out.open("w") as log:
    print("Package modules:",len(compiled),"Binary modules:",len(binary),file=log)
    print("Only binary:",sorted(binary-compiled),"Only package list:",sorted(compiled-binary),file=log)
    for name in sorted(compiled|binary):
        mod=modules.get(name,{})
        raw=mod.get("Dir") or next((p["Module"].get("Dir") for p in pkgs if p.get("Module",{}).get("Path")==name),None)
        print("\nMODULE",name,mod.get("Version",""),file=log)
        if not raw:
            print("NO MODULE DIRECTORY — manual review required",file=log); continue
        base=pathlib.Path(raw)
        dirs={base}
        for p in pkgs:
            if p.get("Module",{}).get("Path")!=name: continue
            directory=pathlib.Path(p["Dir"])
            while directory==base or base in directory.parents:
                dirs.add(directory)
                if directory==base: break
                directory=directory.parent
        files=set()
        for directory in dirs:
            for path in directory.iterdir():
                if path.is_file() and license_name.match(path.name): files.add(path)
        if not files: print("NO LICENSE FILE — manual review required",file=log)
        for path in sorted(files):
            b=path.read_bytes()
            print("FILE",str(path.relative_to(base)),hashlib.sha256(b).hexdigest(),file=log)
            print(b.decode(errors="replace"),file=log)
        for p in pkgs:
            if p.get("Module",{}).get("Path")!=name: continue
            for key in ("GoFiles","CgoFiles","CFiles","CXXFiles","HFiles","SFiles","EmbedFiles"):
                for file in p.get(key,[]):
                    path=pathlib.Path(p["Dir"])/file
                    if path in seen or not path.is_file(): continue
                    seen.add(path)
                    # Flag potentially relevant per-file license notices for review.
                    prefix=path.read_bytes()[:8192].decode(errors="replace")
                    for line in prefix.splitlines()[:80]:
                        if re.search(r"SPDX-License-Identifier|GNU (?:Affero |Lesser )?General Public License|Mozilla Public License",line,re.I):
                            print("HEADER",str(path.relative_to(base)),line[:240],file=log)
    print("\nSTANDARD LIBRARY and generated gomobile wrapper: separate review required.",file=log)
