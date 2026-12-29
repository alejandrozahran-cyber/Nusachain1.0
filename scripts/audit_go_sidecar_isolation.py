"""Go sidecar audit using only a newly initialized disposable loopback PostgreSQL cluster.

Build the Go sidecar from the reviewed checkout, then pass its path and a
local PostgreSQL bin directory. No existing database URL, real keys, or
remote service is used. All synthetic data are removed on exit.
"""
import argparse
import json
import os
import pathlib
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def require(flag, msg):
    if not flag:
        raise RuntimeError(msg)
    print("PASS "+msg,flush=True)

def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sidecar-bin", type=pathlib.Path, required=True)
    ap.add_argument("--pg-bin", type=pathlib.Path, required=True)
    args = ap.parse_args()
    binary, pg_bin = args.sidecar_bin.resolve(), args.pg_bin.resolve()
    if os.getuid() == 0:
        ap.error("run as a non-root user")
    if not binary.is_file() or not os.access(binary, os.X_OK):
        ap.error("missing executable sidecar binary")
    for name in ("initdb", "pg_ctl", "psql"):
        if not (pg_bin / name).is_file():
            ap.error("missing " + name + " in --pg-bin")
    # No inherited DB, network or credential configuration.
    env={k:v for k,v in os.environ.items() if k in {"PATH","HOME","LANG","TZ","TMPDIR","LD_LIBRARY_PATH"}}
    pg_port=port()
    admin_secret=secrets.token_hex(24)
    mirror_secret=secrets.token_hex(24)
    token=secrets.token_hex(24)
    with tempfile.TemporaryDirectory(prefix="zarax-sidecar-pg-") as t:
        root=pathlib.Path(t)
        password=root/"password"
        password.write_text(admin_secret+"\n")
        password.chmod(0o600)
        data=root/"pgdata"
        subprocess.run([str(pg_bin/"initdb"),"-D",str(data),"-U","audit_admin","--auth=scram-sha-256",f"--pwfile={password}","--locale=C","--encoding=UTF8"],
                        check=True,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=90)
        password.unlink()
        ctl=[str(pg_bin/"pg_ctl"),"-D",str(data)]
        pg_started=False
        processes=[]
        rpc_calls=[]
        class MockRust(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length","0")))
                rpc_calls.append(self.path)
                body=b'{"jsonrpc":"2.0","result":0,"id":1}'
                self.send_response(200)
                self.send_header("Content-type","application/json")
                self.send_header("Content-length",str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self,*_): pass
        rpc=ThreadingHTTPServer(("127.0.0.1",0),MockRust)
        thread=threading.Thread(target=rpc.serve_forever,daemon=True)
        thread.start()
        try:
            subprocess.run([*ctl,"-l",str(root/"postgres.log"),"-o",f"-p {pg_port} -h 127.0.0.1 -c unix_socket_directories=","-w","-t","30","start"],
                           check=True,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=40)
            pg_started=True
            admin=f"postgres://audit_admin:{admin_secret}@127.0.0.1:{pg_port}"
            mirror=f"postgres://audit_sidecar:{mirror_secret}@127.0.0.1:{pg_port}"
            def sql(db, statement, dsn=admin):
                cp=subprocess.run([str(pg_bin/"psql"),dsn+"/"+db+"?sslmode=disable","-At","-v","ON_ERROR_STOP=1","-c",statement],
                                  capture_output=True,text=True,env=env,timeout=25)
                if cp.returncode: raise RuntimeError("disposable scratch SQL failed")
                return cp.stdout.strip()
            sql("postgres",f"CREATE ROLE audit_sidecar LOGIN PASSWORD '{mirror_secret}' NOSUPERUSER NOCREATEDB NOCREATEROLE")
            sql("postgres","CREATE DATABASE nusa_bench_go_mirror OWNER audit_sidecar")
            sql("postgres","CREATE DATABASE nusa_bench_go_ledger")
            sql("nusa_bench_go_ledger","CREATE TABLE public.blocks (height bigint PRIMARY KEY, hash text NOT NULL)")
            sql("nusa_bench_go_ledger","INSERT INTO public.blocks VALUES (1,'ledger-sentinel')")
            def config(p,extra):
                return dict(env,NUSA_GO_BIND_ADDR="127.0.0.1",NUSA_GO_PORT=str(p),
                            NUSA_GO_EVENT_LOG=str(root/"events.jsonl"),
                            RUST_RPC_URL=f"http://127.0.0.1:{rpc.server_port}",**extra)
            def refused(extra, message):
                p=port()
                cp=subprocess.run([str(binary)],cwd=root,env=config(p,extra),capture_output=True,text=True,timeout=15)
                require(cp.returncode==1 and message in cp.stderr,"actual sidecar refused "+message)
                with socket.socket() as sock:
                    sock.settimeout(.4)
                    require(sock.connect_ex(("127.0.0.1",p))!=0,"refusal happened before listener")
            refused({"DATABASE_URL":mirror+"/nusa_bench_go_ledger?sslmode=disable","NUSA_GO_EVENT_TOKEN":token},"generic DATABASE_URL")
            refused({"NUSA_GO_DATABASE_URL":mirror+"/nusa_bench_go_mirror?sslmode=disable"},"requires NUSA_GO_EVENT_TOKEN")
            refused({"NUSA_GO_DATABASE_URL":mirror+"/nusa_bench_go_ledger?sslmode=disable","NUSA_GO_EVENT_TOKEN":token},"relations outside the dedicated schema")
            require(sql("nusa_bench_go_ledger","SELECT hash FROM public.blocks WHERE height=1")=="ledger-sentinel","ledger sentinel unchanged")
            require(sql("nusa_bench_go_ledger","SELECT to_regnamespace('zarax_sidecar_events') IS NULL")=="t","no sidecar schema created in ledger DB")
            def call(p,path,body=None,authorized=False,idem_key=None):
                data=json.dumps(body).encode() if body is not None else None
                headers={"Content-Type":"application/json"}
                if authorized: headers["X-Zarax-Event-Token"]=token
                if idem_key is not None: headers["Idempotency-Key"]=idem_key
                req=urllib.request.Request(f"http://127.0.0.1:{p}{path}",data=data,headers=headers)
                try:
                    with urllib.request.urlopen(req,timeout=2) as res:
                        return res.status,json.loads(res.read())
                except urllib.error.HTTPError as exc:
                    return exc.code,None
            def start(extra):
                p=port()
                log=(root/f"sidecar-{p}.log").open("wb")
                proc=subprocess.Popen([str(binary)],cwd=root,env=config(p,extra),stdout=log,stderr=subprocess.STDOUT)
                processes.append((proc,log))
                deadline=time.monotonic()+12
                while time.monotonic()<deadline:
                    if proc.poll() is not None: raise RuntimeError("sidecar failed to boot")
                    try:
                        if call(p,"/health")[0]==200: return proc,p
                    except OSError: pass
                    time.sleep(.1)
                raise RuntimeError("sidecar not healthy")
            def stop(proc):
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=8)
            proc,p=start({})
            require(call(p,"/v1/blocks/latest")[0]==503,"default sidecar persistence disabled")
            stop(proc)
            block={"height":1,"hash":"0x"+"12"*32,"prev_hash":"0x"+"00"*32,"ts":123,"tx_count":1,"successful":1,"failed":0}
            tx={"hash":"0x"+"34"*32,"height":1,"from":"fixture-sender","to":"fixture-receiver","amount":"7","fee":"1","sequence":0,"status":"success","ts":123}
            extra={"NUSA_GO_DATABASE_URL":mirror+"/nusa_bench_go_mirror?sslmode=disable","NUSA_GO_EVENT_TOKEN":token,"RPC_API_KEY":"test-only-mock-key"}
            proc,p=start(extra)
            require(call(p,"/v1/events/block_produced",block)[0]==401,"unauthenticated mirror event refused")
            require(call(p,"/v1/events/block_produced",block,True,"fixture-retry")[0]==200,"authorized synthetic block mirrored")
            require(call(p,"/v1/events/tx_applied",tx,True,"fixture-retry")[0]==200,"authorized synthetic transaction mirrored")
            for path,event,changed in [
                ("/v1/events/block_produced",block,dict(block,hash="0x"+"56"*32)),
                ("/v1/events/tx_applied",tx,dict(tx,amount="8"))]:
                code, retry = call(p,path,dict(reversed(list(event.items()))),True,"fixture-retry")
                require(code==200 and retry.get("deduped") is True,"equivalent keyed retry deduped")
                require(call(p,path,changed,True,"fixture-retry")[0]==409,"different validated payload with same scoped key refused")
                code, retry = call(p,path,event,True,"fixture-retry")
                require(code==200 and retry.get("deduped") is True,"original retry still recognised after conflict")
            require(sql("nusa_bench_go_mirror","SELECT hash FROM zarax_sidecar_events.blocks WHERE height=1")==block["hash"],"conflict left original mirror block unchanged")
            require(sql("nusa_bench_go_mirror","SELECT amount::text FROM zarax_sidecar_events.transactions WHERE hash='"+tx["hash"]+"'")==tx["amount"],"conflict left original mirror amount unchanged")
            code, registry = call(p, "/v1/modules")
            require(code == 200 and registry.get("canonical_metrics_available") is False
                    and registry.get("blocks_seen") == 1 and registry.get("txs_seen") == 1
                    and registry.get("last_observed_hash") == block["hash"],
                    "real registry identifies event observations, not canonical totals")
            descriptors = registry.get("modules", {})
            require(len(descriptors) == 16 and all(
                row.get("canonical_metrics_available") is False
                and row.get("production_service") is False for row in descriptors.values()),
                "all 16 research/observer categories explicitly non-authoritative")
            for name in ("tokenomics", "ubi", "consensus"):
                code, item = call(p, "/v1/modules/" + name)
                metrics = item.get("stats", {}) if isinstance(item, dict) else {}
                require(code == 200 and item.get("canonical_metrics_available") is False
                        and not any(k in metrics for k in ("price", "market_cap", "supply",
                            "capacity_tps_bound", "pool_model_units", "daily_distribution_units")),
                        "legacy simulated figures not presented as live " + name)
            require(call(p, "/v1/modules/tokenomics", {})[0] == 405,
                    "capability registry rejects non-GET requests")
            for path,expected in [("/v1/blocks/latest",block["hash"]),("/v1/blocks/1",block["hash"]),("/v1/blocks",block["hash"]),("/v1/tx/"+tx["hash"],tx["hash"]),("/v1/tx",tx["hash"]),("/v1/tx/latest",tx["hash"])]:
                code,result=call(p,path)
                require(code==200 and expected in json.dumps(result),"qualified mirror read "+path.split("/")[2])
            require(sql("nusa_bench_go_mirror","SELECT count(*) FROM zarax_sidecar_events.blocks")=="1","exact mirror block count")
            require(sql("nusa_bench_go_mirror","SELECT count(*) FROM zarax_sidecar_events.transactions")=="1","exact mirror tx count")
            require(sql("nusa_bench_go_mirror","SELECT to_regclass('public.blocks') IS NULL AND to_regclass('public.transactions') IS NULL")=="t","no public mirror tables exist")
            require(call(p,"/v1/mempool")[0]==200,"read-only Rust mempool mock reachable")
            time.sleep(2)
            require("/v1/control/produce_block" not in rpc_calls and "/" in rpc_calls,"no periodic Rust block-production control call")
            stop(proc)
            proc,p=start(extra)
            require(call(p,"/v1/blocks/latest")[1]["hash"]==block["hash"],"mirror survives restart")
            require(sql("nusa_bench_go_ledger","SELECT hash FROM public.blocks WHERE height=1")=="ledger-sentinel","ledger remains unchanged after mirror operations")
            stop(proc)
            return 0
        finally:
            for proc,log in processes:
                if proc.poll() is None:
                    proc.terminate()
                    try: proc.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        proc.kill();proc.wait(timeout=3)
                log.close()
            rpc.shutdown();rpc.server_close()
            if pg_started:
                subprocess.run([*ctl,"-w","-t","20","stop","-m","fast"],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30,check=False)

if __name__=="__main__":
    raise SystemExit(main())
