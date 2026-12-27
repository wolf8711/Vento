"""Disposable emulator QA only. Foreground cross-user ADB broadcasts, no secrets in output."""
import os, re, subprocess, sys, time, uuid
assert os.environ.get("GITHUB_ACTIONS") == "true"
PKG = "org.vento.xraylab.safety"
user = int(sys.argv[1])
assert 0 < user < 100
def adb(*args, data=None, timeout=10):
    return subprocess.run(["adb", *args], input=data, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=timeout, check=False)
assert adb("shell","getprop","ro.kernel.qemu").stdout.strip() == b"1"
assert adb("shell","id","-u").stdout.strip() == b"0"
def send(token,mode,address,port,username="",password="",cert=""):
    # All fields are fixed synthetic fixture values or locally generated
    # credentials. The command's output and argv are never artifacted.
    return subprocess.Popen(["adb","shell","am","broadcast","--user",str(user),"-f","0x20",
        "--receiver-foreground","-n","com.vento.leakprobe/.LanProbeReceiver",
        "--es","token",token,"--es","mode",mode,"--es","address",address,
        "--ei","port",port,"--es","user",username or "warm","--es","password",password or "warm",
        "--es","certDer",cert or "warm"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def ack(token):
    log=adb("logcat","-d","-s","VentoLanQA:I").stdout.decode(errors="replace")
    matches=re.findall(r"ack token="+re.escape(token)+r" stage=(ready|pass|fail) uid=([0-9]+)",log)
    return [(stage,uid) for stage,uid in matches if int(uid)//100000==user]
warm=str(uuid.uuid4())
p=send(warm,"warm","127.0.0.1","1")
for _ in range(120):
    if any(stage=="pass" for stage,uid in ack(warm)): break
    time.sleep(.5)
else: raise SystemExit("BROKER_WARM_TIMEOUT")
print("BROKER_READY",flush=True)
request = "cache/lan-peer-request"
response = "cache/lan-peer-response"
active = None
last = None
processes=[]
while True:
    for proc in processes[:]:
        if proc.poll() is not None: processes.remove(proc)
    try:
        req=adb("exec-out","run-as",PKG,"cat",request)
        if req.returncode==0:
            fields=req.stdout.decode("ascii").splitlines()
            adb("shell","run-as",PKG,"rm","-f",request)
            if len(fields)!=7: raise SystemExit("BROKER_BAD_REQUEST")
            token,mode,address,port,username,password,cert=fields
            if not (re.fullmatch(r"[a-f0-9-]{36}",token) and mode in {"negative","good","hold","hold-core","closed"}
                    and re.fullmatch(r"[0-9.]+",address) and port.isdigit()
                    and re.fullmatch(r"[A-Za-z0-9_-]+",username)
                    and re.fullmatch(r"[A-Za-z0-9_-]+",password)
                    and re.fullmatch(r"[A-Za-z0-9+/=]+",cert)): raise SystemExit("BROKER_BAD_FIELDS")
            active=token
            last=None
            processes.append(send(token,mode,address,port,username,password,cert))
            del fields, req, password,cert
            print("BROKER_DISPATCH "+mode,flush=True)
        if active:
            results=ack(active)
            if results:
                stage,uid=results[-1]
                if stage!=last:
                    data=(active+" "+stage+" "+uid+"\n").encode()
                    result=adb("shell","run-as",PKG,"sh","-c","'cat > "+response+".tmp && mv "+response+".tmp "+response+"'",data=data)
                    if result.returncode==0:
                        last=stage
                        print("BROKER_ACK "+stage,flush=True)
                        if stage in {"pass","fail"}:active=None
        time.sleep(.1)
    except subprocess.TimeoutExpired:
        time.sleep(.2)
