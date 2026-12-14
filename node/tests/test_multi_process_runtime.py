import asyncio
import json
import os
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from ocw_node.multi_process_runtime import init_cluster, _load_manifest, _read_private_key, propose_demo, propose_recovery_demo
from ocw_node.p2p import node_id_for_key


def _free_base_port():
    for base in range(21000, 50000, 7):
        sockets = []
        try:
            for port in range(base, base + 5):
                sock = socket.socket()
                sock.bind(("127.0.0.1", port))
                sockets.append(sock)
            return base
        except OSError:
            pass
        finally:
            for sock in sockets:
                sock.close()
    raise RuntimeError("no four-port range available")


def test_init_creates_four_unique_private_keys_and_refuses_overwrite(tmp_path):
    manifest = init_cluster(tmp_path / "cluster", _free_base_port())
    document, summary, root = _load_manifest(manifest)
    assert summary["validator_count"] == 4
    ids = set()
    for node in document["nodes"]:
        key_path = root / node["private_key_file"]
        assert key_path.stat().st_mode & 0o777 == 0o600
        key = _read_private_key(key_path)
        node_id = node_id_for_key(key.public_key())
        assert node_id == node["node_id"]
        ids.add(node_id)
    assert len(ids) == 4
    with pytest.raises(Exception, match="not empty"):
        init_cluster(root, _free_base_port())


@pytest.mark.skipif(os.name == "nt", reason="POSIX signal handling is used by the local node runner")
def test_four_process_bft_p2p_commits_same_identity_to_all_independent_registries(tmp_path):
    root = tmp_path / "four-process-cluster"
    manifest = init_cluster(root, _free_base_port())
    document, _, _ = _load_manifest(manifest)
    env = dict(os.environ)
    source_root = str(Path(__file__).resolve().parents[1] / "src")
    env["PYTHONPATH"] = source_root + os.pathsep + env.get("PYTHONPATH", "")
    processes = []
    try:
        api_port = document["nodes"][0]["p2p_port"] + 4
        api_origin = "http://127.0.0.1:8000"
        for index, node in enumerate(document["nodes"]):
            command = [
                sys.executable, "-m", "ocw_node.multi_process_runtime",
                "run-validator", "--manifest", str(manifest),
                "--validator-id", node["validator_id"],
            ]
            if index == 0:
                command.extend([
                    "--api-port", str(api_port),
                    "--allow-origin", api_origin,
                    "--api-refresh-interval", "1",
                ])
            process = subprocess.Popen(
                command,
                cwd=str(Path(__file__).resolve().parents[2]),
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
            processes.append(process)

        deadline = time.monotonic() + 15
        for node in document["nodes"]:
            address = ("127.0.0.1", node["p2p_port"])
            while time.monotonic() < deadline:
                if any(p.poll() is not None for p in processes):
                    errors = [p.stderr.read() for p in processes if p.poll() is not None]
                    pytest.fail("validator process exited during startup: " + "\n".join(errors))
                try:
                    with socket.create_connection(address, timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                pytest.fail("validator did not open P2P listener: " + str(address))

        # The elected API validator exposes the same live node/BFT/P2P services
        # on loopback; CORS is restricted to the explicitly configured browser origin.
        health_deadline = time.monotonic() + 10
        health_headers = None
        while time.monotonic() < health_deadline:
            try:
                request = urllib.request.Request(
                    f"http://127.0.0.1:{api_port}/health",
                    headers={"Origin": api_origin},
                )
                with urllib.request.urlopen(request, timeout=1) as response:
                    health_headers = dict(response.headers)
                    health = json.loads(response.read())
                if health.get("ok") is True:
                    break
            except (OSError, urllib.error.URLError):
                exited = [process for process in processes if process.poll() is not None]
                if exited:
                    details = []
                    for process in exited:
                        try:
                            details.append(process.stderr.read())
                        except Exception:
                            details.append("unable to read validator stderr")
                    pytest.fail("validator exited before browser API health check: " + "\\n".join(details))
                time.sleep(0.1)
        assert health_headers is not None, "browser API did not start on the elected local validator; validator processes remained alive"
        assert health_headers.get("Access-Control-Allow-Origin") == api_origin

        result = asyncio.run(propose_demo(manifest, timeout=20))
        one_id = result["one_id"]

        # Wait for the browser status monitor to observe a fresh 3-of-4 BFT/P2P quorum.
        status_deadline = time.monotonic() + 15
        status = {}
        while time.monotonic() < status_deadline:
            request = urllib.request.Request(
                f"http://127.0.0.1:{api_port}/v1/network/status",
                headers={"Origin": api_origin},
            )
            with urllib.request.urlopen(request, timeout=2) as response:
                status = json.loads(response.read())
            if status.get("state") == "quorum_verified":
                break
            time.sleep(0.2)
        assert status.get("state") == "quorum_verified", status
        assert status.get("quorum") == 3
        assert len(status.get("matching_validators", [])) >= 3
        assert result["genesis_height"] == 0
        assert len(result["genesis_finalized_by"]) == 4
        genesis_hashes = set()
        for node in document["nodes"]:
            node_root = root / document["data_root"] / node["state_dir"]
            genesis_db = node_root / "genesis-finalization.sqlite3"
            with sqlite3.connect(genesis_db) as db:
                row = db.execute(
                    "SELECT epoch,height,genesis_hash,ceremony_digest FROM finalized_genesis WHERE singleton=1"
                ).fetchone()
            assert row and row[0:2] == (0, 0)
            genesis_hashes.add(row[2])
            archive_db = node_root / "p2p.sqlite3.certificates.sqlite3"
            with sqlite3.connect(archive_db) as db:
                cert_row = db.execute(
                    "SELECT certificate_json FROM commit_certificates WHERE epoch=0 AND height=0"
                ).fetchone()
            assert cert_row
            genesis_certificate = json.loads(cert_row[0])
            assert genesis_certificate["value"]["operation"] == "network.genesis"
            assert "ceremony_certificate" in genesis_certificate["value"]
        assert len(genesis_hashes) == 1, "initial validators finalized different Genesis hashes"
        committed = set()
        commit_deadline = time.monotonic() + 20
        while time.monotonic() < commit_deadline:
            committed.clear()
            for node in document["nodes"]:
                db_path = root / document["data_root"] / node["state_dir"] / "registry.sqlite3"
                if db_path.exists():
                    with sqlite3.connect(db_path) as db:
                        exists = db.execute(
                            "SELECT 1 FROM identities WHERE one_id=?", (one_id,)
                        ).fetchone()
                    if exists:
                        committed.add(node["validator_id"])
            if len(committed) == 4:
                break
            if any(p.poll() is not None for p in processes):
                errors = [p.stderr.read() for p in processes if p.poll() is not None]
                pytest.fail("validator process exited during consensus: " + "\n".join(errors))
            time.sleep(0.1)
        assert len(committed) == 4, "BFT commit did not reach all four independent registry databases"

        # Simulate an unavailable non-leader guardian; consensus leadership remains reachable.
        leader_id = min(node["validator_id"] for node in document["nodes"])
        requester_id = max(node["validator_id"] for node in document["nodes"])
        offline_index = next(
            index for index, node in enumerate(document["nodes"])
            if node["validator_id"] not in {leader_id, requester_id}
        )
        unavailable = processes[offline_index]
        unavailable.terminate()
        unavailable.wait(timeout=5)
        recovery = asyncio.run(propose_recovery_demo(manifest, result["document"], timeout=20))
        assert recovery["revision"] == 2
        assert document["nodes"][offline_index]["validator_id"] not in recovery["guardian_approvals"]
        assert len(set(recovery["guardian_approvals"])) == 2
        recovered = set()
        recovery_deadline = time.monotonic() + 20
        while time.monotonic() < recovery_deadline:
            recovered.clear()
            for node in document["nodes"]:
                db_path = root / document["data_root"] / node["state_dir"] / "registry.sqlite3"
                with sqlite3.connect(db_path) as db:
                    row = db.execute(
                        "SELECT revision, document_json FROM identities WHERE one_id=?", (one_id,)
                    ).fetchone()
                    if row and row[0] == 2:
                        recovered.add(node["validator_id"])
                        assert json.loads(row[1])["revision"] == 2
            if len(recovered) == 3:
                break
            unexpected_exits = [
                p for index, p in enumerate(processes)
                if index != offline_index and p.poll() is not None
            ]
            if unexpected_exits:
                errors = [p.stderr.read() for p in unexpected_exits]
                pytest.fail("validator process exited during ONE ID recovery: " + "\n".join(errors))
            time.sleep(0.1)
        assert len(recovered) == 3, "threshold recovery was not committed to all three live validator registries"
        offline_db = root / document["data_root"] / document["nodes"][offline_index]["state_dir"] / "registry.sqlite3"
        with sqlite3.connect(offline_db) as db:
            offline_row = db.execute(
                "SELECT revision FROM identities WHERE one_id=?", (one_id,)
            ).fetchone()
        assert offline_row and offline_row[0] == 1, "offline validator should remain unchanged until certified catch-up"
        # The offline replica is expected to remain stale until it rejoins.
        for index, node in enumerate(document["nodes"]):
            if index == offline_index:
                continue
            db_path = root / document["data_root"] / node["state_dir"] / "registry.sqlite3"
            with sqlite3.connect(db_path) as db:
                consumed = db.execute(
                    "SELECT 1 FROM consumed_requests WHERE request_id=?", (recovery["request_id"],)
                ).fetchone()
            assert consumed, "live replicas must persist the recovery replay marker"

        # Restart the returning guardian with its original durable state. Startup
        # must pull and verify the missing BFT certificate before applying revision 2.
        processes[offline_index] = subprocess.Popen(
            [sys.executable, "-m", "ocw_node.multi_process_runtime",
             "run-validator", "--manifest", str(manifest),
             "--validator-id", document["nodes"][offline_index]["validator_id"]],
            cwd=str(Path(__file__).resolve().parents[2]),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        rejoin_deadline = time.monotonic() + 20
        while time.monotonic() < rejoin_deadline:
            with sqlite3.connect(offline_db) as db:
                row = db.execute(
                    "SELECT revision FROM identities WHERE one_id=?", (one_id,)
                ).fetchone()
                consumed = db.execute(
                    "SELECT 1 FROM consumed_requests WHERE request_id=?", (recovery["request_id"],)
                ).fetchone()
            if row and row[0] == 2 and consumed:
                break
            if processes[offline_index].poll() is not None:
                pytest.fail("returning validator exited during certified catch-up: " + processes[offline_index].stderr.read())
            time.sleep(0.1)
        assert row and row[0] == 2, "returning guardian did not apply the missed certified ONE ID revision"
        assert consumed, "returning guardian did not restore the recovery replay marker"
        with sqlite3.connect(root / document["data_root"] / document["nodes"][offline_index]["state_dir"] / "genesis-finalization.sqlite3") as db:
            restored_genesis = db.execute(
                "SELECT epoch,height,genesis_hash FROM finalized_genesis WHERE singleton=1"
            ).fetchone()
        assert restored_genesis and restored_genesis[0:2] == (0, 0), (
            "returning validator did not retain/recover the BFT-finalized Genesis record"
        )
    finally:
        for process in processes:
            if process.poll() is None:
                process.terminate()
        for process in processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
