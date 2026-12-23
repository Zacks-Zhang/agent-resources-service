from __future__ import annotations

import asyncio
import os
import re
import subprocess
import sys
import time
import uuid
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

import asyncpg
import pytest
from asyncpg import exceptions as pg

# fmt: off
ROOT = Path(__file__).resolve().parents[3]
COMPOSE = ROOT / "deploy" / "compose" / "compose.yml"
MIGRATIONS = ROOT / "migrations" / "skill"
MIGRATION = "001_skill_root_artifacts.expand.sql"
PASSWORD = "local-only-password"
DATABASE = "ars_persistence"
CALLER_TABLES = {
    "skill_sources", "skills", "skill_versions", "skill_files", "skill_scans",
    "skill_root_artifact_grants", "skill_releases", "skill_events",
}
TABLES = CALLER_TABLES | {"skill_root_artifacts"}
SEEDED_TABLES = CALLER_TABLES - {"skill_root_artifact_grants"}
TOTAL_ROWS = "SELECT " + " + ".join(
    f"(SELECT count(*) FROM skill.{table})" for table in sorted(SEEDED_TABLES)
)

def _d(char: str) -> str:
    return "sha256:" + char * 64

DA, DB, DC, DA2 = (_d(char) for char in "abcd")
RA, RB, RA2, RF = (_d(char) for char in "1234")
EVIDENCE, REVOCATION, RAL = _d("5"), _d("6"), _d("7")

def _compose(project: str, *args: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "compose", "--project-name", project, "--file", str(COMPOSE), *args],
        capture_output=True, text=True, timeout=timeout, check=False,
    )

def _run_migration(project: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable, "-m", "migrations._runner", "--domain", "skill",
            "--directory", str(MIGRATIONS), "--phase", "expand", "--database-url",
            f"postgresql://skill_migrator:{PASSWORD}@postgres:5432/{DATABASE}", "--",
            "docker", "compose", "--project-name", project, "--file", str(COMPOSE),
            "exec", "-T", "postgres", "psql",
        ],
        cwd=ROOT, capture_output=True, text=True, timeout=120, check=False,
    )

async def _connect(port: int, user: str) -> asyncpg.Connection:
    return await asyncpg.connect(host="127.0.0.1", port=port, user=user, password=PASSWORD,
                                 database=DATABASE)

async def _prepare(port: int) -> None:
    deadline = time.monotonic() + 60
    while True:
        try:
            admin = await _connect(port, "ars_admin")
            break
        except (OSError, asyncpg.PostgresError) as error:
            if time.monotonic() >= deadline:
                raise RuntimeError("PostgreSQL did not become ready") from error
            await asyncio.sleep(0.25)
    try:
        await admin.execute(
            "CREATE ROLE skill_migrator LOGIN PASSWORD 'local-only-password' "
            "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
        )
        await admin.execute("CREATE SCHEMA skill AUTHORIZATION skill_migrator")
        await admin.execute(
            "CREATE ROLE skill_app LOGIN PASSWORD 'local-only-password' "
            "NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
        )
        await admin.execute(f"GRANT CONNECT ON DATABASE {DATABASE} TO skill_migrator, skill_app")
    finally:
        await admin.close()

@contextmanager
def _postgres() -> Generator[tuple[str, int], None, None]:
    project = f"ars-skill-migration-{os.getpid()}-{uuid.uuid4().hex}"
    try:
        started = _compose(project, "up", "--detach", "postgres", timeout=600)
        if started.returncode != 0:
            raise RuntimeError(started.stderr)
        published = _compose(project, "port", "postgres", "5432")
        if published.returncode != 0:
            raise RuntimeError(published.stderr)
        port = int(published.stdout.strip().splitlines()[-1].rsplit(":", 1)[1])
        asyncio.run(_prepare(port))
        yield project, port
    finally:
        stopped = _compose(project, "down", "--volumes", timeout=90)
        if stopped.returncode != 0:
            raise RuntimeError(stopped.stderr)

async def _scope(conn: asyncpg.Connection, tenant: str, caller: str) -> None:
    await conn.execute("SELECT set_config('app.tenant_id',$1,false),"
                       "set_config('app.caller_id',$2,false)", tenant, caller)

async def _assert_schema(admin: asyncpg.Connection, app: asyncpg.Connection) -> None:
    assert "16.15" in await admin.fetchval("SHOW server_version")
    history = [tuple(row) for row in await admin.fetch(
        "SELECT phase,revision,file_name,checksum FROM skill._ars_migration_history")]
    assert len(history) == 1 and history[0][:3] == ("expand", "1", MIGRATION)
    assert re.fullmatch(r"[0-9a-f]{64}", history[0][3])
    tables = {row[0] for row in await admin.fetch(
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
        "WHERE n.nspname='skill' AND c.relkind='r' AND c.relname<>'_ars_migration_history'"
    )}
    assert tables == TABLES and [p.name for p in MIGRATIONS.iterdir()] == [MIGRATION]
    role = await admin.fetchrow(
        "SELECT rolsuper,rolbypassrls,rolinherit,rolcreatedb,rolcreaterole,rolreplication "
        "FROM pg_roles WHERE rolname='skill_app'"
    )
    assert tuple(role) == (False, False, False, False, False, False)
    owners = await admin.fetch(
        "SELECT c.relname,pg_get_userbyid(c.relowner) FROM pg_class c "
        "JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='skill' AND c.relkind='r'"
    )
    assert {tuple(row) for row in owners} == {
        (name, "skill_migrator") for name in TABLES | {"_ars_migration_history"}
    }
    functions = await admin.fetch(
        "SELECT p.proname,p.prosecdef,p.proconfig FROM pg_proc p "
        "JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='skill'")
    assert functions and all(not row[1] and any(c.startswith("search_path=") for c in row[2])
                             for row in functions)
    assert await admin.fetchval("SELECT has_schema_privilege('skill_app','skill','USAGE')")
    assert not await admin.fetchval("SELECT has_schema_privilege('skill_app','skill','CREATE')")
    rls = await admin.fetch(
        "SELECT c.relname,c.relrowsecurity,c.relforcerowsecurity,"
        "(SELECT count(*) FROM pg_policy p WHERE p.polrelid=c.oid) FROM pg_class c "
        "JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='skill' "
        "AND c.relkind='r' AND c.relname<>'_ars_migration_history'"
    )
    assert all(row[1] and row[2] and row[3] >= 1 for row in rls)
    assert {row[0] for row in rls} == TABLES
    privileges = {row[0]: tuple(row[1:]) for row in await admin.fetch(
        "SELECT c.relname,has_table_privilege('skill_app',c.oid,'SELECT'),"
        "has_table_privilege('skill_app',c.oid,'INSERT'),"
        "has_table_privilege('skill_app',c.oid,'UPDATE'),"
        "has_table_privilege('skill_app',c.oid,'DELETE') FROM pg_class c "
        "JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='skill' AND c.relkind='r'"
    )}
    assert privileges == {
        "skill_sources": (True, True, True, False), "skills": (True, True, True, False),
        "skill_versions": (True, True, False, False), "skill_files": (True, True, False, False),
        "skill_scans": (True, True, False, False),
        "skill_root_artifacts": (True, False, False, False),
        "skill_root_artifact_grants": (True, True, False, False),
        "skill_releases": (True, True, True, False), "skill_events": (True, True, False, False),
        "_ars_migration_history": (False, False, False, False),
    }
    assert await admin.fetchval("SELECT has_column_privilege('skill_app','skill.skill_events',"
                                "'published_at','UPDATE')")
    assert not await admin.fetchval("SELECT has_column_privilege('skill_app',"
                                    "'skill.skill_events','payload_hash','UPDATE')")
    assert await admin.fetchval("SELECT data_type FROM information_schema.columns "
        "WHERE table_schema='skill' AND table_name='skill_sources' "
        "AND column_name='enabled'") == "boolean"
    with pytest.raises(pg.InsufficientPrivilegeError):
        await app.fetchval("SELECT count(*) FROM skill._ars_migration_history")

async def _seed(conn: asyncpg.Connection, tenant: str, caller: str, suffix: str) -> None:
    content, report = (DA, RA) if suffix == "a" else (DB, RB)
    await conn.execute(f"""
        INSERT INTO skill.skill_sources VALUES
          ('{tenant}','{caller}','src-{suffix}','git','org/{suffix}','[]'::jsonb,true,1,now());
        INSERT INTO skill.skills VALUES
          ('{tenant}','{caller}','skill-{suffix}','Skill {suffix}',
           '["stable"]'::jsonb,'private',now());
        INSERT INTO skill.skill_versions VALUES
          ('{tenant}','{caller}','ver-{suffix}','skill-{suffix}','src-{suffix}','1.0',
           '{{"name":"demo"}}'::jsonb,'SKILL.md','{content}','rev-{suffix}','passed',now());
        INSERT INTO skill.skill_files VALUES
          ('{tenant}','{caller}','ver-{suffix}','SKILL.md','{content}',12,'instructions',now());
        INSERT INTO skill.skill_scans VALUES
          ('{tenant}','{caller}','scan-{suffix}','skill-{suffix}','ver-{suffix}',
           '{content}','passed','[]'::jsonb,'{report}',now());
        INSERT INTO skill.skill_releases VALUES
          ('{tenant}','{caller}','rel-draft-{suffix}','skill-{suffix}','ver-{suffix}',
           '{content}','lock-{suffix}','draft',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,now(),now());
        INSERT INTO skill.skill_events VALUES
          ('{tenant}','{caller}','event-{suffix}1','skill','skill-{suffix}',1,
           'skill.version.created',now(),'1.0.0','{suffix * 32}','{{"skill_id":"skill-{suffix}"}}',
           '{report}',NULL,now());
    """)

async def _assert_isolation(app: asyncpg.Connection, migrator: asyncpg.Connection) -> None:
    for tenant, caller, suffix in (("tenant-a", "a", "a"), ("tenant-b", "b", "b")):
        await _scope(app, tenant, caller)
        await _seed(app, tenant, caller, suffix)
    for table in sorted(SEEDED_TABLES):
        await _scope(app, "tenant-a", "a")
        assert await app.fetch(f"SELECT DISTINCT tenant_id,caller_id FROM skill.{table}") == [
            ("tenant-a", "a")
        ]
        await _scope(app, "tenant-b", "b")
        assert await app.fetch(f"SELECT DISTINCT tenant_id,caller_id FROM skill.{table}") == [
            ("tenant-b", "b")
        ]
    for tenant, caller in (("", ""), ("tenant-a", ""), ("", "a"), ("tenant-a", "wrong")):
        await _scope(app, tenant, caller)
        assert await app.fetchval(TOTAL_ROWS) == 0
        with pytest.raises(pg.InsufficientPrivilegeError):
            await app.execute("INSERT INTO skill.skill_sources VALUES "
                "('tenant-a','a','bad-scope','git','ns','[]'::jsonb,true,1,now())")
    await _scope(app, "tenant-a", "a")
    with pytest.raises(pg.InsufficientPrivilegeError):
        await app.execute("INSERT INTO skill.skill_sources VALUES "
            "('tenant-b','b','cross','git','ns','[]'::jsonb,true,1,now())")
    assert await app.execute("UPDATE skill.skills SET name='pwned' "
        "WHERE tenant_id='tenant-b' AND caller_id='b'") == "UPDATE 0"
    await _scope(migrator, "tenant-a", "a")
    assert await migrator.execute("DELETE FROM skill.skills "
        "WHERE tenant_id='tenant-b' AND caller_id='b'") == "DELETE 0"
    await _scope(migrator, "tenant-b", "b")
    with pytest.raises(pg.ForeignKeyViolationError):
        await migrator.execute("INSERT INTO skill.skill_files VALUES "
            f"('tenant-b','b','ver-a','cross.txt','{DB}',1,'other',now())")

async def _assert_catalog(app: asyncpg.Connection, migrator: asyncpg.Connection) -> None:
    await migrator.executemany("INSERT INTO skill.skill_root_artifacts VALUES ($1,$2,now())",
                               [(DA, 10), (DB, 11), (DC, 12)])
    await _scope(app, "tenant-a", "a")
    assert await app.fetchval("SELECT count(*) FROM skill.skill_root_artifacts") == 0
    for _ in range(2):
        await app.execute("INSERT INTO skill.skill_root_artifact_grants VALUES "
            "('tenant-a','a',$1,now()) ON CONFLICT DO NOTHING", DA)
    assert await app.fetch("SELECT content_digest FROM skill.skill_root_artifacts") == [(DA,)]
    await _scope(app, "tenant-b", "b")
    assert await app.fetchval("SELECT count(*) FROM skill.skill_root_artifacts") == 0
    with pytest.raises(pg.InsufficientPrivilegeError):
        await app.execute("INSERT INTO skill.skill_root_artifact_grants VALUES "
            "('tenant-a','a',$1,now())", DC)
    for _ in range(2):
        await app.execute("INSERT INTO skill.skill_root_artifact_grants VALUES "
            "('tenant-b','b',$1,now()) ON CONFLICT DO NOTHING", DB)
    assert await app.fetch("SELECT content_digest FROM skill.skill_root_artifacts") == [(DB,)]
    await _scope(app, "tenant-a", "a")
    assert await app.fetch("SELECT content_digest FROM skill.skill_root_artifacts") == [(DA,)]
    for sql in (
        f"INSERT INTO skill.skill_root_artifacts VALUES ('{_d('7')}',1,now())",
        "UPDATE skill.skill_root_artifact_grants SET created_at=now()",
        "DELETE FROM skill.skill_root_artifact_grants",
    ):
        with pytest.raises(pg.InsufficientPrivilegeError):
            await app.execute(sql)

async def _assert_constraints(app: asyncpg.Connection, migrator: asyncpg.Connection) -> None:
    await _scope(app, "tenant-a", "a")
    file_ins = "INSERT INTO skill.skill_files VALUES "
    scan_ins = "INSERT INTO skill.skill_scans VALUES "
    skill_ins = "INSERT INTO skill.skills VALUES "
    source_ins = "INSERT INTO skill.skill_sources VALUES "
    ver_ins = "INSERT INTO skill.skill_versions VALUES "
    event_ins = "INSERT INTO skill.skill_events VALUES "
    release_ins = ("INSERT INTO skill.skill_releases (tenant_id,caller_id,release_id,skill_id,"
                   "version_id,content_digest,lock_reference,state")
    bad = [
        file_ins + "('tenant-a','a','ver-a','x',$1,1,'binary',now())",
        scan_ins + "('tenant-a','a','s1','skill-a','ver-a',$1,'pending','[]',$2,now())",
        release_ins + ") VALUES ('tenant-a','a','r1','skill-a','ver-a',$1,'l','revoked')",
        skill_ins + "('tenant-a','a','k1','Bad','{}'::jsonb,'private',now())",
        skill_ins + "('tenant-a','a','k2','Bad','[\"x\",\"x\"]'::jsonb,'private',now())",
        source_ins + "('tenant-a','a','s1','git','ns','[\"\"]'::jsonb,true,1,now())",
        scan_ins + "('tenant-a','a','s2','skill-a','ver-a',$1,'passed','[\"x\",\"x\"]',$2,now())",
        ver_ins + "('tenant-a','a','v1','skill-a',NULL,'1.0','[]'::jsonb,'SKILL.md',"
        "$1,'r','passed',now())",
        event_ins + "('tenant-a','a','e1','skill','skill-a',2,'skill.version.created',now(),'1',"
        "'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','[]',$1,now())",
        file_ins + "('tenant-a','a','ver-a','',$1,1,'other',now())",
        file_ins + "('tenant-a','a','ver-a','/abs',$1,1,'other',now())",
        file_ins + "('tenant-a','a','ver-a','C:/abs',$1,1,'other',now())",
        file_ins + "('tenant-a','a','ver-a','a/../b',$1,1,'other',now())",
        file_ins + "('tenant-a','a','ver-a',$1,$2,1,'other',now())",
        file_ins + "('tenant-a','a','ver-a','neg',$1,-1,'other',now())",
        file_ins + "('tenant-a','a','ver-a','big',$1,2147483649,'other',now())",
        release_ins + ") VALUES ('tenant-a','a','missing','skill-a','ver-a',$1,'l','verified')",
        release_ins + ",dependency_closure_ref) VALUES "
        "('tenant-a','a','draft-evidence','skill-a','ver-a',$1,'l','draft','r')",
        release_ins + ",revocation_index_ref) VALUES "
        "('tenant-a','a','partial','skill-a','ver-a',$1,'l','draft','r')",
        release_ins + ",revocation_index_ref,revocation_index_digest,revocation_watermark) VALUES "
        "('tenant-a','a','zero-wm','skill-a','ver-a',$1,'l','draft','i',$2,0)",
    ]
    params = ((DA,), (DA, RA), (DA,), (), (), (), (DA, RA), (DA,), (RA,), (DA,), (DA,), (DA,),
              (DA,), ("a\\b", DA), (DA,), (DA,), (DA,), (DA,), (DA,), (DA, REVOCATION))
    for sql, args in zip(bad, params, strict=True):
        with pytest.raises(pg.CheckViolationError):
            await app.execute(sql, *args)
    for sql in (
        "INSERT INTO skill.skill_root_artifacts VALUES ('sha256:bad',1,now())",
        f"INSERT INTO skill.skill_root_artifacts VALUES ('{DA2}',-1,now())",
    ):
        with pytest.raises(pg.CheckViolationError):
            await migrator.execute(sql)

async def _assert_r1_constraints(app: asyncpg.Connection) -> None:
    await _scope(app, "tenant-a", "a")
    whitespace_sql = (
        "INSERT INTO skill.skill_sources (tenant_id,caller_id,source_id,kind,namespace) "
        "VALUES ('tenant-a','a','r1-ws','git',$1)",
        "INSERT INTO skill.skills (tenant_id,caller_id,skill_id,name) "
        "VALUES ('tenant-a','a','r1-ws',$1)",
        f"INSERT INTO skill.skill_versions (tenant_id,caller_id,version_id,skill_id,format_version,"
        f"manifest,entrypoint,content_digest,source_revision,scan_state) VALUES "
        f"('tenant-a','a','r1-ws','skill-a','1.0','{{}}'::jsonb,'SKILL.md','{DA}',$1,'passed')",
        f"INSERT INTO skill.skill_releases (tenant_id,caller_id,release_id,skill_id,version_id,"
        f"content_digest,lock_reference,state) VALUES "
        f"('tenant-a','a','r1-ws','skill-a','ver-a','{DA}',$1,'draft')",
        f"INSERT INTO skill.skill_events (tenant_id,caller_id,event_id,domain,aggregate_id,"
        f"aggregate_seq,event_type,occurred_at,schema_version,trace_id,payload_json,payload_hash) "
        f"VALUES ('tenant-a','a','r1-ws','skill','skill-a',2,'skill.version.created',now(),$1,"
        f"'{'b' * 32}','{{}}'::jsonb,'{RA}')",
        "INSERT INTO skill.skill_sources (tenant_id,caller_id,source_id,kind,namespace,allowlist) "
        "VALUES ('tenant-a','a','r1-allow','git','ns',jsonb_build_array($1::text))",
        "INSERT INTO skill.skills (tenant_id,caller_id,skill_id,name,tags) "
        "VALUES ('tenant-a','a','r1-tags','ok',jsonb_build_array($1::text))",
        f"INSERT INTO skill.skill_scans (tenant_id,caller_id,scan_id,skill_id,version_id,"
        f"content_digest,verdict,findings,report_digest) VALUES "
        f"('tenant-a','a','r1-find','skill-a','ver-a','{DA}','passed',"
        f"jsonb_build_array($1::text),'{RA}')",
    )
    for value in ("\t", "\n", "\r", " "):
        for sql in whitespace_sql:
            with pytest.raises(pg.CheckViolationError):
                await app.execute(sql, value)
    trimmed_sql = (
        (f"INSERT INTO skill.skill_releases (tenant_id,caller_id,release_id,skill_id,version_id,"
          f"content_digest,lock_reference,state) VALUES "
          f"('tenant-a','a','r1-trim','skill-a','ver-a','{DA}',$1,'draft')", ("\tlocked",)),
        (f"INSERT INTO skill.skill_releases (tenant_id,caller_id,release_id,skill_id,version_id,"
          f"content_digest,lock_reference,state,dependency_closure_ref,dependency_closure_digest,"
          f"scan_id,scan_report_ref,scan_report_digest,signature_provenance_ref,"
          f"signature_provenance_digest) VALUES ('tenant-a','a','r1-dep','skill-a','ver-a',"
          f"'{DA}','lock','verified',$1,'{EVIDENCE}','scan-a','scan','{RA}','sig','{EVIDENCE}')",
         ("locked\n",)),
        (f"INSERT INTO skill.skill_releases (tenant_id,caller_id,release_id,skill_id,version_id,"
          f"content_digest,lock_reference,state,revocation_index_ref,revocation_index_digest,"
          f"revocation_watermark) VALUES ('tenant-a','a','r1-rev','skill-a','ver-a','{DA}',"
          f"'lock','draft',$1,'{REVOCATION}',1)", (" locked ",)),
    )
    for sql, args in trimmed_sql:
        with pytest.raises(pg.CheckViolationError):
            await app.execute(sql, *args)
    await app.execute(f"INSERT INTO skill.skill_files VALUES "
        f"('tenant-a','a','ver-a','dir/file','{DA}',1,'other',now())")
    for path in ("\t", "dir/", "dir/./file", "dir//file", "dir/../dir/file", "dir/file.",
                 " dir/file", "dir/file ", "dir<file", "dir\rfile"):
        with pytest.raises(pg.CheckViolationError):
            await app.execute("INSERT INTO skill.skill_files VALUES "
                f"('tenant-a','a','ver-a',$1,'{DA}',1,'other',now())", path)
async def _assert_release_scan(app: asyncpg.Connection, migrator: asyncpg.Connection) -> None:
    await _scope(app, "tenant-a", "a")
    base = ("INSERT INTO skill.skill_releases (tenant_id,caller_id,release_id,skill_id,version_id,"
        "content_digest,lock_reference,state,dependency_closure_ref,dependency_closure_digest,"
        "scan_id,scan_report_ref,scan_report_digest,signature_provenance_ref,"
        "signature_provenance_digest) "
        "VALUES ('tenant-a','a',$1,'skill-a',$2,$3,'l','verified','dep',$4,$5,'scan',$6,'sig',$7)")
    await app.execute(base, "verified-ok", "ver-a", DA, EVIDENCE, "scan-a", RA, EVIDENCE)
    await app.execute(f"INSERT INTO skill.skill_versions VALUES ('tenant-a','a','ver-a2',"
        f"'skill-a',NULL,'1.0','{{}}'::jsonb,'SKILL.md','{DA2}','rev-a2','passed',now());"
        f"INSERT INTO skill.skill_scans VALUES ('tenant-a','a','scan-a2','skill-a','ver-a2',"
        f"'{DA2}','passed','[]','{RA2}',now());"
        f"INSERT INTO skill.skill_scans VALUES ('tenant-a','a','scan-failed','skill-a','ver-a',"
        f"'{DA}','failed','[]','{RF}',now());")
    for release, version, digest, scan, report in (
        ("cross", "ver-a", DA, "scan-b", RA), ("wrong-ver", "ver-a", DA, "scan-a2", RA),
        ("wrong-digest", "ver-a2", DA2, "scan-a2", RA),
        ("failed", "ver-a", DA, "scan-failed", RF), ("missing", "ver-a", DA, "nope", RA)):
        with pytest.raises(pg.RaiseError):
            await app.execute(base, release, version, digest, EVIDENCE, scan, report, EVIDENCE)
    with pytest.raises(pg.RaiseError):
        await app.execute(base, "wrong-content", "ver-a2", DA, EVIDENCE, "scan-a2", RA2,
                          EVIDENCE)
    await app.execute(f"INSERT INTO skill.skill_scans VALUES "
        f"('tenant-a','a','scan-a-alt','skill-a','ver-a','{DA}','passed','[]','{RAL}',now())")
    await app.execute("INSERT INTO skill.skill_releases (tenant_id,caller_id,release_id,skill_id,"
        f"version_id,content_digest,lock_reference,state) VALUES "
        f"('tenant-a','a','r1-lifecycle','skill-a','ver-a','{DA}','lock-a','draft')")
    for state in ("resolving", "scanning"):
        assert await app.execute("UPDATE skill.skill_releases SET state=$1 "
            "WHERE tenant_id='tenant-a' AND caller_id='a' AND release_id='r1-lifecycle'",
            state) == "UPDATE 1"
    assert await app.execute("UPDATE skill.skill_releases SET state='verified',"
        "dependency_closure_ref='dep',dependency_closure_digest=$1,scan_id='scan-a',"
        "scan_report_ref='scan',scan_report_digest=$2,signature_provenance_ref='sig',"
        "signature_provenance_digest=$1 WHERE tenant_id='tenant-a' AND caller_id='a' "
        "AND release_id='r1-lifecycle'", EVIDENCE, RA) == "UPDATE 1"
    clear = ("dependency_closure_ref=NULL,dependency_closure_digest=NULL,scan_id=NULL,"
        "scan_report_ref=NULL,scan_report_digest=NULL,signature_provenance_ref=NULL,"
        "signature_provenance_digest=NULL")
    mutations = (
        ("UPDATE skill.skill_releases SET scan_id='scan-a-alt',scan_report_digest=$1 "
         "WHERE tenant_id='tenant-a' AND caller_id='a' AND release_id='r1-lifecycle'", (RAL,)),
        ("UPDATE skill.skill_releases SET lock_reference='rebound' "
         "WHERE tenant_id='tenant-a' AND caller_id='a' AND release_id='r1-lifecycle'", ()),
        (f"UPDATE skill.skill_releases SET {clear} "
         "WHERE tenant_id='tenant-a' AND caller_id='a' AND release_id='r1-lifecycle'", ()),
        (f"UPDATE skill.skill_releases SET state='draft',{clear} "
         "WHERE tenant_id='tenant-a' AND caller_id='a' AND release_id='r1-lifecycle'", ()),
    )
    for sql, args in mutations:
        with pytest.raises((pg.RaiseError, pg.CheckViolationError)):
            await app.execute(sql, *args)
    row = await app.fetchrow("SELECT state,lock_reference,scan_id,dependency_closure_ref,"
        "scan_report_digest FROM skill.skill_releases WHERE release_id='r1-lifecycle'")
    assert tuple(row) == ("verified", "lock-a", "scan-a", "dep", RA)
    for state in ("published", "deprecated"):
        assert await app.execute("UPDATE skill.skill_releases SET state=$1 "
            "WHERE tenant_id='tenant-a' AND caller_id='a' AND release_id='r1-lifecycle'",
            state) == "UPDATE 1"
    row = await app.fetchrow("SELECT state,lock_reference,scan_id,dependency_closure_ref,"
        "scan_report_digest FROM skill.skill_releases WHERE release_id='r1-lifecycle'")
    assert tuple(row) == ("deprecated", "lock-a", "scan-a", "dep", RA)
    await _scope(migrator, "tenant-a", "a")
    with pytest.raises(pg.RaiseError):
        await migrator.execute("DELETE FROM skill.skill_releases WHERE release_id='r1-lifecycle'")
    await app.execute("INSERT INTO skill.skill_releases (tenant_id,caller_id,release_id,skill_id,"
        "version_id,content_digest,lock_reference,state,revocation_index_ref,revocation_index_digest,"
        f"revocation_watermark) VALUES ('tenant-a','a','rev-ok','skill-a','ver-a','{DA}','l',"
        f"'draft','idx','{REVOCATION}',1)")

async def _assert_events(app: asyncpg.Connection, migrator: asyncpg.Connection) -> None:
    await _scope(app, "tenant-a", "a")
    base = ("INSERT INTO skill.skill_events VALUES ('tenant-a','a',$1,'skill','skill-a',$2,"
        "'skill.version.created',now(),'1', $3,'{}'::jsonb,$4)")
    for event, seq in (("event-a1", 2), ("event-a2", 1)):
        with pytest.raises(pg.UniqueViolationError):
            await app.execute(base, event, seq, "a" * 32, RA)
    for event, seq, trace, digest in (("zero-trace", 3, "0" * 32, RA),
        ("short-trace", 4, "a" * 31, RA), ("bad-hash", 5, "a" * 32, "sha256:bad")):
        with pytest.raises(pg.CheckViolationError):
            await app.execute(base, event, seq, trace, digest)
    await app.execute("UPDATE skill.skill_events SET published_at=now() "
        "WHERE tenant_id='tenant-a' AND caller_id='a' AND event_id='event-a1'")
    for value in ("NULL", "now() + interval '1 second'"):
        with pytest.raises(pg.RaiseError):
            await app.execute(f"UPDATE skill.skill_events SET published_at={value} "
                "WHERE tenant_id='tenant-a' AND caller_id='a' AND event_id='event-a1'")
    assert await app.fetchval("SELECT published_at IS NOT NULL FROM skill.skill_events "
        "WHERE event_id='event-a1'")
    with pytest.raises(pg.InsufficientPrivilegeError):
        await app.execute("UPDATE skill.skill_events SET payload_hash=$1 "
            "WHERE event_id='event-a1'", DC)
    for sql in (
        "DELETE FROM skill.skill_events WHERE event_id='event-a1'",
        "DELETE FROM skill.skill_releases WHERE release_id='verified-ok'",
    ):
        with pytest.raises(pg.InsufficientPrivilegeError):
            await app.execute(sql)
    await _scope(migrator, "tenant-a", "a")
    with pytest.raises(pg.RaiseError):
        await migrator.execute("UPDATE skill.skill_events SET payload_hash=$1 "
            "WHERE event_id='event-a1'", DC)
    with pytest.raises(pg.RaiseError):
        await migrator.execute("DELETE FROM skill.skill_events WHERE event_id='event-a1'")
    assert await migrator.fetchval("SELECT count(*) FROM skill.skill_events "
        "WHERE event_id='event-a1'") == 1

async def _exercise(port: int) -> None:
    admin, migrator, app = await asyncio.gather(_connect(port, "ars_admin"),
        _connect(port, "skill_migrator"), _connect(port, "skill_app"))
    try:
        await _assert_schema(admin, app)
        await _assert_isolation(app, migrator)
        await _assert_catalog(app, migrator)
        await _assert_constraints(app, migrator)
        await _assert_r1_constraints(app)
        await _assert_release_scan(app, migrator)
        await _assert_events(app, migrator)
    finally:
        await asyncio.gather(admin.close(), migrator.close(), app.close())

def test_skill_root_migration_on_real_postgresql() -> None:
    with _postgres() as (project, port):
        first = _run_migration(project)
        assert first.returncode == 0, first.stderr
        assert "skill: expand revision 1 applied" in first.stdout
        second = _run_migration(project)
        assert second.returncode == 0, second.stderr
        assert "skill: expand revision 1 already applied" in second.stdout
        asyncio.run(_exercise(port))
