#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Run A239 and A240 against an isolated, already cached Oracle Free ARM64 image."""
import os
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

IMAGE = "container-registry.oracle.com/database/free@sha256:385337c62bf9f826f84eced4f3a6f4fc06192c845cacf40193bc19566a95a14d"
CASES = "TestServedDynamicOracleUserAgainstOracleA239|TestServedOracleTwoUserStaticRotationKeepsGrantsA240"
LABEL = "trstctl.lab.oracle"


def docker(*args, data=None):
    # Never print SQL, container logs or database connection material.
    result = subprocess.run(
        ["docker", *args], input=data, text=True, capture_output=True, timeout=45, check=False
    )
    if result.returncode:
        raise RuntimeError(f"Docker {args[0]} failed in the disposable Oracle lab")
    return result.stdout.strip()


def password():
    return "Aa7" + secrets.token_hex(10)


def seed(container, admin, first):
    sql = f"""whenever oserror exit failure
whenever sqlerror exit failure
connect / as sysdba
set heading off feedback off pages 0
alter session set container=FREEPDB1;
declare
  file_path varchar2(1024);
begin
  select substr(file_name, 1, instr(file_name, '/', -1)) || 'labtest.dbf'
    into file_path from dba_data_files where tablespace_name='SYSTEM' and rownum=1;
  execute immediate 'create tablespace labdata datafile ' || dbms_assert.enquote_literal(file_path)
    || ' size 24M autoextend off';
end;
/
create user orders no authentication default tablespace labdata quota 5M on labdata;
create user billing no authentication default tablespace labdata quota 5M on labdata;
create table orders.items (id varchar2(60) primary key);
create table billing.invoices (id varchar2(60) primary key);
insert into orders.items values ('order-1');
insert into billing.invoices values ('invoice-1');
commit;
create role orders_reader;
grant create session to orders_reader;
grant select on orders.items to orders_reader;
create user lab_admin identified by "{admin}";
grant create session, create user, alter user, drop user, alter system to lab_admin;
grant select on sys.v_$session to lab_admin;
grant orders_reader to lab_admin with admin option;
create user orders_app_a identified by "{first}";
create user orders_app_b identified by "{password()}";
grant orders_reader to orders_app_a, orders_app_b;
select 'ready' from dual where not exists (
  select 1 from dba_role_privs where grantee='LAB_ADMIN' and granted_role='DBA'
);
exit
"""
    if docker("exec", "-i", container, "sqlplus", "-s", "-l", "/nolog", data=sql) != "ready":
        raise RuntimeError("Could not verify the isolated Oracle schema and non-DBA administrator")


def run_cases(directory, container, address, system):
    admin, first = password(), password()
    seed(container, admin, first)
    dsn_file, system_file = directory / "admin", directory / "system"
    dsn_file.write_text(f"oracle://LAB_ADMIN:{admin}@{address}/FREEPDB1?SSL=false")
    system_file.write_text(system)
    env = os.environ.copy()
    env.update(
        TRSTCTL_A239_ORACLE_ADDR=address,
        TRSTCTL_A239_ORACLE_SERVICE="FREEPDB1",
        TRSTCTL_A239_ORACLE_CONTAINER=container,
        TRSTCTL_A239_ORACLE_ADMIN_DSN_FILE=str(dsn_file),
        TRSTCTL_A239_ORACLE_SYSTEM_PASSWORD_FILE=str(system_file),
        TRSTCTL_A240_ORACLE_INITIAL_PASSWORD=first,
    )
    result = subprocess.run(
        ["go", "test", "./internal/server", "-run", f"^({CASES})$", "-count=1", "-json"],
        env=env, capture_output=True, check=False,
    )
    proof = subprocess.run(
        [sys.executable, "-I", "scripts/ci/verify_go_passes.py", CASES],
        input=result.stdout, check=False,
    )
    if result.returncode or proof.returncode:
        raise RuntimeError("Oracle lease and rotation cases did not both run and pass")


def main():
    os.umask(0o077)
    endpoint = os.environ.get("DOCKER_HOST")
    if not endpoint or os.environ.get("DOCKER_CONTEXT"):
        endpoint = docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    if not endpoint.startswith("unix://"):
        raise RuntimeError("Use a local Docker daemon with a Unix socket")
    if docker("image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", IMAGE) != "linux/arm64":
        raise RuntimeError("Cache the pinned Linux ARM64 Oracle Free Lite image first")
    token = secrets.token_hex(15)
    # Without an init process, dead server processes can leave KILLED sessions
    # behind. Oracle refuses DROP USER with ORA-01940 while they remain.
    container = docker(
        "run", "-d", "--init", "--pull=never", "--label", f"{LABEL}={token}",
        "--memory=2g", "--cpus=2", "--pids-limit=512", "--shm-size=640m",
        "-e", "INIT_SGA_SIZE=768", "-e", "INIT_PGA_SIZE=256",
        "-p", "127.0.0.1::1521", "--entrypoint", "sleep", IMAGE, "1800",
    )
    if not re.fullmatch("[a-f0-9]{64}", container):
        raise RuntimeError("No unique lab container ID")
    try:
        address = docker("port", container, "1521")
        if not re.fullmatch(r"127\.0\.0\.1:[0-9]{1,5}", address):
            raise RuntimeError("Oracle listener is not restricted to a single loopback port")
        system = password()
        docker("exec", "-i", container, "sh", "-ec", "umask 077; cat >/tmp/boot", data=system)
        docker(
            "exec", "-d", container, "sh", "-ec",
            'export ORACLE_PWD="$(cat /tmp/boot)"; rm /tmp/boot; '
            'exec "$SCRIPT_BASE_DIR/$RUN_FILE" >/tmp/boot-log 2>&1',
        )
        for _ in range(160):
            if docker("exec", container, "sh", "-c",
                      'grep -qF "DATABASE IS READY TO USE" /tmp/boot-log && echo ready || true'):
                break
            time.sleep(1)
        else:
            raise RuntimeError("Oracle Free Lite never reported ready")
        with tempfile.TemporaryDirectory() as temp:
            run_cases(Path(temp), container, address, system)
    finally:
        label = docker("inspect", "--format", '{{index .Config.Labels "' + LABEL + '"}}', container)
        if label != token:
            raise RuntimeError("Refusing to clean up a container without the expected owner label")
        if docker("inspect", "--format", "{{.State.Paused}}", container) == "true":
            docker("unpause", container)
        docker("rm", "-f", "-v", container)


if __name__ == "__main__":
    def terminate(*_):
        raise SystemExit(1)

    signal.signal(signal.SIGTERM, terminate)
    try:
        main()
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"Oracle lab failed. {error}") from None
