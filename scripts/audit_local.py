#!/usr/bin/env python3
"""Run real audit flows on a fresh loopback-only PostgreSQL cluster.

No Docker, admin credentials, production databases or CI env spoofing needed.
Build the scratch binaries first with cargo build --locked --bins (optionally
--release). Only use deterministic test keys, never a production checkout's
.env. The cluster and all its synthetic data are removed after the run.
"""
import argparse
import os
import pathlib
import re
import secrets
import socket
import subprocess
import sys
import tempfile

import benchmark_tps as bench

ROOT = pathlib.Path(__file__).resolve().parent.parent


def available_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pg-bin", type=pathlib.Path, required=True,
                    help="directory containing initdb, pg_ctl and psql")
    ap.add_argument("--profile", choices=("debug", "release"), default="debug")
    ap.add_argument("--stage", choices=("layer", "financial", "tps", "recovery"), required=True)
    ap.add_argument("--count", type=int, default=200)
    ap.add_argument("--out", default="")
    ap.add_argument("--native-signature", choices=("ed25519", "hybrid"), default="ed25519",
                    help="TPS stage only; hybrid workloads use disposable scratch keys")
    ap.add_argument("--binary-dir", type=pathlib.Path, default=None,
                    help="TPS stage only; explicit prebuilt scratch binaries")
    ap.add_argument("--label", default="local-audit")
    ap.add_argument("--consensus-timings", action="store_true",
                    help="TPS stage only: collect bounded local consensus phase observations")
    args = ap.parse_args()
    if os.getuid() == 0:
        ap.error("run as a non-root user")
    if any((directory / ".env").exists() for directory in (ROOT, *ROOT.parents)):
        ap.error("use a clean test-only checkout without .env in it or its parents")
    unsafe = [key for key in os.environ if re.match(
        r"^(NUSA_|ZRAX_|ZARAX_LOCAL_CONSENSUS_TIMINGS$|DATABASE_URL$|VALIDATOR|GENESIS_|BRIDGE_|P2P_|RPC_|GO_EVENT_|OPERATOR_|ORACLE_|FAUCET_|CONSENSUS_|MODULE_|EPOCH_|PG)", key)]
    if unsafe:
        ap.error("unset live configuration variables before local audit: " + ", ".join(sorted(unsafe)))
    tools = ("initdb", "pg_ctl", "psql")
    if args.stage == "recovery":
        tools += ("pg_dump", "pg_restore")
    for tool in tools:
        if not (args.pg_bin / tool).is_file():
            ap.error(f"missing {tool} in --pg-bin")
    if args.stage != "tps" and (args.binary_dir is not None or args.native_signature != "ed25519" or args.consensus_timings):
        ap.error("custom binary, signature or timing settings apply only to the TPS stage")
    binary_dir = args.binary_dir.resolve() if args.binary_dir else ROOT / "target" / args.profile
    for name in ("nusa-node", "gen_nusa_tx", "sign_module_request"):
        if not (binary_dir / name).is_file():
            ap.error(f"missing {name}; build the selected profile first")
    if args.count < 1:
        ap.error("--count must be positive")
    # Child processes inherit only ordinary execution settings; don't let
    # unrelated API credentials or hidden node configuration leak to them.
    env = {key: value for key, value in os.environ.items()
           if key in {"PATH", "HOME", "LANG", "TZ", "LD_LIBRARY_PATH", "TMPDIR", "TPS_SENDER_POOL"}
           or key.startswith("LC_")}
    os.environ.clear()
    os.environ.update(env)
    pg_bin = args.pg_bin.resolve()
    with tempfile.TemporaryDirectory(prefix="zarax-local-pg-") as tmp:
        path = pathlib.Path(tmp)
        data = path / "data"
        password = secrets.token_hex(24)
        password_file = path / "password"
        password_file.write_text(password + "\n")
        password_file.chmod(0o600)
        subprocess.run([str(pg_bin / "initdb"), "-D", str(data), "-U", "zarax_local",
                        "--auth=scram-sha-256", f"--pwfile={password_file}",
                        "--locale=C", "--encoding=UTF8"], check=True, timeout=120)
        password_file.unlink()
        port = available_port()
        ctl = [str(pg_bin / "pg_ctl"), "-D", str(data)]
        startup = [*ctl, "-l", str(path / "postgres.log"), "-o",
                   f"-p {port} -h 127.0.0.1 -c unix_socket_directories=", "-w", "-t", "30", "start"]
        try:
            subprocess.run(startup, check=True, timeout=45)
            pg = f"postgres://zarax_local:{password}@127.0.0.1:{port}"
            def configure():
                bench.configure_scratch_postgres(pg, str(pg_bin / "psql"))
            if args.stage in ("layer", "recovery"):
                import audit_layer_flow
                if args.stage == "layer":
                    return audit_layer_flow.main(args.profile, configure)

                # Only the just-created isolated loopback cluster is used.
                # Fixed names, no external database/path input, no DROP,
                # no restore-over-existing database or cross-operator key sharing.
                def recovery(node, node_env, rpc_port, observe):
                    before = observe()
                    node.terminate()
                    node.wait(timeout=10)
                    if node.poll() is None:
                        raise RuntimeError("scratch source process still running")
                    from audit_local_recovery import restore_archive
                    dest = "nusa_bench_layer_restore"
                    audit_layer_flow.h.fresh_dbs([dest])
                    restore_archive(pg_bin=pg_bin, port=port, password=password, scratch=path)
                    # The fixture has no external upgrade state. Keep restored
                    # node's local path separate; this drill covers DB only.
                    copied_env = dict(node_env)
                    copied_env["NUSA_UPGRADE_STATE_FILE"] = str(path / "restored-upgrade.json")
                    restored = audit_layer_flow.h.start_node(
                        "audit-layer-restored", rpc_port, dest, copied_env)
                    after = observe()
                    if before != after:
                        raise RuntimeError("restored database evidence disagrees with source")
                    print("PASS fresh scratch database restore matches exact tip/root, balances, "
                          "sequences, L2 state and receipts", flush=True)
                    restored.terminate()
                    restored.wait(timeout=10)
                    source = audit_layer_flow.h.start_node(
                        "audit-layer-original-after-restore", rpc_port,
                        "nusa_bench_layer_flow", node_env)
                    if observe() != before:
                        raise RuntimeError("original scratch database evidence changed")
                    print("PASS original scratch database still matches the backup point",
                          flush=True)
                    source.terminate()
                    source.wait(timeout=10)

                return audit_layer_flow.main(args.profile, configure, require_replay_worker=True,
                                             recovery_rehearsal=recovery)
            if args.stage == "financial":
                import audit_financial_flow
                return audit_financial_flow.main(args.profile, configure)
            sys.argv = [sys.argv[0], "--skip-build", "--strict", "--profile", args.profile,
                        "--topologies", "3val,4val", "--kinds", "native",
                        "--concurrencies", "100", "--count", str(args.count),
                        "--native-signature", args.native_signature, "--binary-dir", str(binary_dir),
                        "--label", args.label] + (["--out", args.out] if args.out else []) + (["--consensus-timings"] if args.consensus_timings else [])
            return bench.main(configure)
        finally:
            # Stop only our private cluster. No command can drop an arbitrary DB.
            subprocess.run([*ctl, "-w", "-t", "20", "stop", "-m", "fast"], check=False, timeout=30)


if __name__ == "__main__":
    sys.exit(main())
