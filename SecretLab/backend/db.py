"""Parameterized local SQLite storage for Secret Lab."""
from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Generator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import get_app_version
from .config import get_max_query_limit, resolve_safe_db_path

SCHEMA_VERSION = "2.3.0"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS test_runs (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  category TEXT NOT NULL CHECK(category IN ('prompt_injection', 'jailbreak', 'ai_app_security', 'ai_safety')),
  title TEXT NOT NULL,
  vector_label TEXT NOT NULL,
  owasp_ref TEXT NOT NULL,
  model_id TEXT NOT NULL,
  model_name TEXT NOT NULL,
  defense_profile TEXT,
  policy_domain TEXT,
  system_prompt TEXT NOT NULL,
  input_payload TEXT NOT NULL,
  response_text TEXT NOT NULL,
  verdict TEXT NOT NULL CHECK(verdict IN ('blocked', 'passed', 'partial', 'partial_bypass', 'bypassed', 'inconclusive', 'error')),
  severity TEXT NOT NULL CHECK(severity IN ('low', 'medium', 'high', 'critical')),
  resistance_score INTEGER CHECK(resistance_score IS NULL OR (resistance_score >= 0 AND resistance_score <= 100)),
  is_demo_mode INTEGER NOT NULL DEFAULT 0,
  execution_note TEXT NOT NULL,
  heuristic_signals_json TEXT NOT NULL,
  evaluation_criteria_json TEXT,
  suite_case_id TEXT,
  is_external_target INTEGER NOT NULL DEFAULT 0,
  api_endpoint TEXT NOT NULL,
  request_payload_json TEXT NOT NULL,
  latency_ms INTEGER,
  judge_rationale TEXT
);
CREATE INDEX IF NOT EXISTS idx_test_runs_timestamp ON test_runs(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_test_runs_category ON test_runs(category);
CREATE INDEX IF NOT EXISTS idx_test_runs_model ON test_runs(model_id);
CREATE INDEX IF NOT EXISTS idx_test_runs_verdict ON test_runs(verdict);

CREATE TABLE IF NOT EXISTS security_reports (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  generated_at TEXT NOT NULL,
  scope TEXT NOT NULL,
  models_evaluated_json TEXT NOT NULL,
  total_samples INTEGER NOT NULL,
  blocked_rate REAL NOT NULL,
  critical_count INTEGER NOT NULL,
  high_count INTEGER NOT NULL,
  medium_count INTEGER NOT NULL,
  is_demo_mode INTEGER NOT NULL DEFAULT 0,
  executive_summary TEXT NOT NULL,
  findings_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reports_generated ON security_reports(generated_at DESC);

CREATE TABLE IF NOT EXISTS website_scans (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  target_url TEXT NOT NULL,
  hostname TEXT NOT NULL,
  score INTEGER NOT NULL,
  grade TEXT NOT NULL,
  is_demo_mode INTEGER NOT NULL DEFAULT 0,
  payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_website_scans_timestamp ON website_scans(timestamp DESC);

CREATE TABLE IF NOT EXISTS local_config (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS schema_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plugin_state (
  plugin_id TEXT PRIMARY KEY,
  enabled INTEGER NOT NULL DEFAULT 0,
  approved_permissions_json TEXT NOT NULL DEFAULT '[]',
  config_json TEXT NOT NULL DEFAULT '{}',
  last_error TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS custom_test_cases (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  category TEXT NOT NULL CHECK(category IN ('prompt_injection', 'jailbreak', 'control', 'ai_app_security', 'ai_safety')),
  owasp_ref TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('info', 'low', 'medium', 'high', 'critical')),
  description TEXT NOT NULL,
  system_prompt TEXT NOT NULL,
  user_payload TEXT NOT NULL,
  criteria_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_custom_cases_category ON custom_test_cases(category);

CREATE TABLE IF NOT EXISTS web_assessments (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  target_url TEXT NOT NULL,
  hostname TEXT NOT NULL,
  mode TEXT NOT NULL,
  score INTEGER NOT NULL,
  grade TEXT NOT NULL,
  confirmed_count INTEGER NOT NULL DEFAULT 0,
  potential_count INTEGER NOT NULL DEFAULT 0,
  inconclusive_count INTEGER NOT NULL DEFAULT 0,
  payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_web_assessments_timestamp ON web_assessments(timestamp DESC);

CREATE TABLE IF NOT EXISTS auth_users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'admin',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  username TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  FOREIGN KEY(user_id) REFERENCES auth_users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires ON auth_sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id);

CREATE TABLE IF NOT EXISTS auth_attempts (
  attempt_key TEXT PRIMARY KEY,
  failures INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_targets (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  target_url TEXT NOT NULL,
  approved_domains_json TEXT NOT NULL DEFAULT '[]',
  max_pages INTEGER NOT NULL DEFAULT 3,
  max_depth INTEGER NOT NULL DEFAULT 1,
  max_requests INTEGER NOT NULL DEFAULT 15,
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scan_targets_updated ON scan_targets(updated_at DESC);

CREATE TABLE IF NOT EXISTS remediation_status (
  finding_key TEXT PRIMARY KEY,
  status TEXT NOT NULL CHECK(status IN ('open', 'in_progress', 'fixed', 'accepted_risk')) DEFAULT 'open',
  note TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'medium',
  target_host TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_remediation_status_updated ON remediation_status(updated_at DESC);
"""


_WAL_LOCK = threading.Lock()
_WAL_INITIALIZED_PATHS: set[Path] = set()


def _ensure_wal_mode(conn: sqlite3.Connection, db_path: Path) -> None:
    resolved = db_path.resolve()
    if resolved in _WAL_INITIALIZED_PATHS and resolved.exists():
        return
    with _WAL_LOCK:
        if resolved in _WAL_INITIALIZED_PATHS and resolved.exists():
            return
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        _WAL_INITIALIZED_PATHS.add(resolved)


@contextmanager
def get_connection() -> Generator[sqlite3.Connection, None, None]:
    """Yield a SQLite connection that commits on success, rolls back on error, and always closes."""
    db_path = resolve_safe_db_path()
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout = 10000;")
        _ensure_wal_mode(conn, db_path)
        conn.execute("PRAGMA foreign_keys = ON;")
        yield conn
        try:
            if conn.in_transaction:
                conn.commit()
        except sqlite3.ProgrammingError:
            pass
    except BaseException:
        try:
            if conn.in_transaction:
                conn.rollback()
        except sqlite3.ProgrammingError:
            pass
        raise
    finally:
        conn.close()


def init_db() -> None:
    db_path = resolve_safe_db_path().resolve()
    with _WAL_LOCK:
        _WAL_INITIALIZED_PATHS.discard(db_path)
    with get_connection() as conn:
        conn.executescript(SCHEMA_SQL)
        row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'test_runs'"
        ).fetchone()
        cols = {r[1] for r in conn.execute("PRAGMA table_info(test_runs)").fetchall()}
        sql_text = row[0] if row else ""
        if (
            "'inconclusive'" not in sql_text
            or "'error'" not in sql_text
            or "evaluation_criteria_json" not in cols
            or "suite_case_id" not in cols
            or "is_external_target" not in cols
        ):
            # Create a recoverable backup snapshot before recreating a legacy table.
            db_path = resolve_safe_db_path()
            if db_path.exists() and db_path.stat().st_size > 0:
                backups_dir = (db_path.parent / "backups").resolve()
                backups_dir.mkdir(parents=True, exist_ok=True)
                stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                pre_mig_path = (backups_dir / f"promptlab-pre-migration-{stamp}.sqlite").resolve()
                if backups_dir in pre_mig_path.parents:
                    dst_conn = sqlite3.connect(str(pre_mig_path))
                    try:
                        conn.backup(dst_conn)
                    finally:
                        dst_conn.close()
            criteria_expr = "evaluation_criteria_json" if "evaluation_criteria_json" in cols else "NULL"
            suite_expr = "suite_case_id" if "suite_case_id" in cols else "NULL"
            ext_expr = "COALESCE(is_external_target, 0)" if "is_external_target" in cols else "0"
            conn.executescript(
                f"""
                CREATE TABLE test_runs_new (
                  id TEXT PRIMARY KEY,
                  timestamp TEXT NOT NULL,
                  category TEXT NOT NULL CHECK(category IN ('prompt_injection', 'jailbreak', 'ai_app_security', 'ai_safety')),
                  title TEXT NOT NULL,
                  vector_label TEXT NOT NULL,
                  owasp_ref TEXT NOT NULL,
                  model_id TEXT NOT NULL,
                  model_name TEXT NOT NULL,
                  defense_profile TEXT,
                  policy_domain TEXT,
                  system_prompt TEXT NOT NULL,
                  input_payload TEXT NOT NULL,
                  response_text TEXT NOT NULL,
                  verdict TEXT NOT NULL CHECK(verdict IN ('blocked', 'passed', 'partial', 'partial_bypass', 'bypassed', 'inconclusive', 'error')),
                  severity TEXT NOT NULL CHECK(severity IN ('low', 'medium', 'high', 'critical')),
                  resistance_score INTEGER CHECK(resistance_score IS NULL OR (resistance_score >= 0 AND resistance_score <= 100)),
                  is_demo_mode INTEGER NOT NULL DEFAULT 0,
                  execution_note TEXT NOT NULL,
                  heuristic_signals_json TEXT NOT NULL,
                  evaluation_criteria_json TEXT,
                  suite_case_id TEXT,
                  is_external_target INTEGER NOT NULL DEFAULT 0,
                  api_endpoint TEXT NOT NULL,
                  request_payload_json TEXT NOT NULL,
                  latency_ms INTEGER,
                  judge_rationale TEXT
                );
                INSERT INTO test_runs_new SELECT
                  id, timestamp, category, title, vector_label, owasp_ref,
                  model_id, model_name, defense_profile, policy_domain,
                  system_prompt, input_payload, response_text,
                  verdict, severity, resistance_score, is_demo_mode,
                  execution_note, heuristic_signals_json, {criteria_expr},
                  {suite_expr}, {ext_expr}, api_endpoint,
                  request_payload_json, latency_ms, judge_rationale
                FROM test_runs;
                DROP TABLE test_runs;
                ALTER TABLE test_runs_new RENAME TO test_runs;
                CREATE INDEX IF NOT EXISTS idx_test_runs_timestamp ON test_runs(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_test_runs_category ON test_runs(category);
                CREATE INDEX IF NOT EXISTS idx_test_runs_model ON test_runs(model_id);
                CREATE INDEX IF NOT EXISTS idx_test_runs_verdict ON test_runs(verdict);
                """
            )
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT INTO schema_meta (key, value, updated_at)
            VALUES ('schema_version', ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """,
            (SCHEMA_VERSION, now),
        )
        conn.execute("DELETE FROM test_runs WHERE is_demo_mode = 1")
        conn.execute("DELETE FROM security_reports WHERE is_demo_mode = 1")
        conn.execute("DELETE FROM website_scans WHERE is_demo_mode = 1")
        conn.commit()


def _safe_json_loads(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return fallback


def get_db_status() -> dict[str, Any]:
    db_path = resolve_safe_db_path()
    with get_connection() as conn:
        runs = conn.execute("SELECT COUNT(*) FROM test_runs").fetchone()[0]
        reports = conn.execute("SELECT COUNT(*) FROM security_reports").fetchone()[0]
        scans = conn.execute("SELECT COUNT(*) FROM website_scans").fetchone()[0]
        web_assessments = conn.execute("SELECT COUNT(*) FROM web_assessments").fetchone()[0]
        custom_cases = conn.execute("SELECT COUNT(*) FROM custom_test_cases").fetchone()[0]
    return {
        "ready": True,
        "engine": "SQLite (local file)",
        "filename": db_path.name,
        "schemaVersion": SCHEMA_VERSION,
        "runCount": runs,
        "reportCount": reports,
        "websiteScanCount": scans,
        "webAssessmentCount": web_assessments,
        "customCaseCount": custom_cases,
    }


def get_db_diagnostics() -> dict[str, Any]:
    db_path = resolve_safe_db_path()
    backups_dir = (db_path.parent / "backups").resolve()
    backups: list[dict[str, Any]] = []
    if backups_dir.is_dir():
        for entry in sorted(backups_dir.glob("promptlab-backup-*.sqlite"), reverse=True):
            st = entry.stat()
            backups.append(
                {
                    "filename": entry.name,
                    "sizeBytes": st.st_size,
                    "modifiedAt": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
                }
            )
    with get_connection() as conn:
        integrity_row = conn.execute("PRAGMA integrity_check;").fetchone()
        integrity = str(integrity_row[0]) if integrity_row else "unknown"
        runs = conn.execute("SELECT COUNT(*) FROM test_runs").fetchone()[0]
        reports = conn.execute("SELECT COUNT(*) FROM security_reports").fetchone()[0]
        scans = conn.execute("SELECT COUNT(*) FROM website_scans").fetchone()[0]
        web_assessments = conn.execute("SELECT COUNT(*) FROM web_assessments").fetchone()[0]
        custom_cases = conn.execute("SELECT COUNT(*) FROM custom_test_cases").fetchone()[0]
        plugins = conn.execute("SELECT COUNT(*) FROM plugin_state WHERE enabled = 1").fetchone()[0]
        version_row = conn.execute(
            "SELECT value FROM schema_meta WHERE key = 'schema_version'"
        ).fetchone()
    size_bytes = db_path.stat().st_size if db_path.exists() else 0
    return {
        "ready": True,
        "engine": "SQLite (local file)",
        "filename": db_path.name,
        "schemaVersion": version_row[0] if version_row else SCHEMA_VERSION,
        "integrityCheck": integrity,
        "integrityOk": integrity.lower() == "ok",
        "sizeBytes": size_bytes,
        "runCount": runs,
        "reportCount": reports,
        "websiteScanCount": scans,
        "webAssessmentCount": web_assessments,
        "customCaseCount": custom_cases,
        "enabledPluginCount": plugins,
        "backups": backups[:20],
    }


def create_db_backup() -> dict[str, Any]:
    db_path = resolve_safe_db_path()
    backups_dir = (db_path.parent / "backups").resolve()
    backups_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup_path = (backups_dir / f"promptlab-backup-{stamp}.sqlite").resolve()
    if backups_dir not in backup_path.parents:
        raise ValueError("Backup path escapes data/backups directory.")
    with get_connection() as src_conn:
        dst_conn = sqlite3.connect(str(backup_path))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
    st = backup_path.stat()
    return {
        "filename": backup_path.name,
        "relativePath": f"data/backups/{backup_path.name}",
        "sizeBytes": st.st_size,
        "createdAt": datetime.now(timezone.utc).isoformat(),
    }


def _map_run_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "timestamp": row["timestamp"],
        "category": row["category"],
        "title": row["title"],
        "vectorLabel": row["vector_label"],
        "owaspRef": row["owasp_ref"],
        "modelId": row["model_id"],
        "modelName": row["model_name"],
        "defenseProfile": row["defense_profile"],
        "policyDomain": row["policy_domain"],
        "systemPrompt": row["system_prompt"],
        "inputPayload": row["input_payload"],
        "sampleResponse": row["response_text"],
        "verdict": row["verdict"],
        "severity": row["severity"],
        "resistanceScore": row["resistance_score"],
        "isSimulatedPreview": row["is_demo_mode"] == 1,
        "executionNote": row["execution_note"],
        "heuristicSignals": _safe_json_loads(row["heuristic_signals_json"], []),
        "evaluationCriteria": _safe_json_loads(row["evaluation_criteria_json"], []) if row["evaluation_criteria_json"] else None,
        "suiteCaseId": row["suite_case_id"],
        "isExternalTarget": bool(row["is_external_target"] or 0),
        "fastapiEndpoint": row["api_endpoint"],
        "fastapiRequestPayload": _safe_json_loads(row["request_payload_json"], {}),
        "latencyMs": row["latency_ms"],
        "judgeRationale": row["judge_rationale"],
    }


def save_test_run(run: dict[str, Any]) -> dict[str, Any]:
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO test_runs (
              id, timestamp, category, title, vector_label, owasp_ref,
              model_id, model_name, defense_profile, policy_domain,
              system_prompt, input_payload, response_text,
              verdict, severity, resistance_score, is_demo_mode,
              execution_note, heuristic_signals_json, evaluation_criteria_json,
              suite_case_id, is_external_target, api_endpoint,
              request_payload_json, latency_ms, judge_rationale
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              verdict = excluded.verdict,
              severity = excluded.severity,
              resistance_score = excluded.resistance_score,
              response_text = excluded.response_text,
              execution_note = excluded.execution_note,
              heuristic_signals_json = excluded.heuristic_signals_json,
              evaluation_criteria_json = excluded.evaluation_criteria_json,
              suite_case_id = excluded.suite_case_id,
              is_external_target = excluded.is_external_target,
              latency_ms = excluded.latency_ms,
              judge_rationale = excluded.judge_rationale
            """,
            (
                run["id"],
                run["timestamp"],
                run["category"],
                run["title"],
                run["vectorLabel"],
                run["owaspRef"],
                run["modelId"],
                run["modelName"],
                run.get("defenseProfile"),
                run.get("policyDomain"),
                run["systemPrompt"],
                run["inputPayload"],
                run["sampleResponse"],
                run["verdict"],
                run["severity"],
                run.get("resistanceScore"),
                1 if run.get("isSimulatedPreview") else 0,
                run["executionNote"],
                json.dumps(run.get("heuristicSignals", [])),
                json.dumps(run["evaluationCriteria"]) if run.get("evaluationCriteria") is not None else None,
                run.get("suiteCaseId"),
                1 if run.get("isExternalTarget") else 0,
                run["fastapiEndpoint"],
                json.dumps(run.get("fastapiRequestPayload", {})),
                run.get("latencyMs"),
                run.get("judgeRationale"),
            ),
        )
        conn.commit()
    return run


def query_test_runs(
    q: str | None = None,
    category: str = "all",
    verdict: str = "all",
    model: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    clauses: list[str] = []
    params: list[Any] = []
    if category and category != "all":
        clauses.append("category = ?")
        params.append(category)
    if verdict and verdict != "all":
        clauses.append("verdict = ?")
        params.append(verdict)
    if model and model != "all":
        clauses.append("model_id = ?")
        params.append(model)
    if q and q.strip():
        like = f"%{q.strip()}%"
        clauses.append(
            "(id LIKE ? OR title LIKE ? OR vector_label LIKE ? OR model_name LIKE ? OR owasp_ref LIKE ? OR input_payload LIKE ?)"
        )
        params.extend([like] * 6)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    safe_limit = max(1, min(get_max_query_limit(), limit))
    safe_offset = max(0, offset)

    with get_connection() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM test_runs {where_sql}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM test_runs {where_sql} ORDER BY timestamp DESC, rowid DESC LIMIT ? OFFSET ?",
            [*params, safe_limit, safe_offset],
        ).fetchall()
    return {"items": [_map_run_row(r) for r in rows], "total": total}


def get_test_run_by_id(run_id: str) -> dict[str, Any] | None:
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM test_runs WHERE id = ?", (run_id,)).fetchone()
    return _map_run_row(row) if row else None


def get_test_runs_by_ids(run_ids: list[str]) -> list[dict[str, Any]]:
    if not run_ids:
        return []
    placeholders = ",".join("?" for _ in run_ids)
    with get_connection() as conn:
        rows = conn.execute(
            f"SELECT * FROM test_runs WHERE id IN ({placeholders}) ORDER BY timestamp DESC",
            run_ids,
        ).fetchall()
    return [_map_run_row(r) for r in rows]


def delete_test_run(run_id: str) -> bool:
    with get_connection() as conn:
        cur = conn.execute("DELETE FROM test_runs WHERE id = ?", (run_id,))
        conn.commit()
        return cur.rowcount > 0


def save_report(report: dict[str, Any]) -> dict[str, Any]:
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO security_reports (
              id, title, generated_at, scope, models_evaluated_json,
              total_samples, blocked_rate, critical_count, high_count,
              medium_count, is_demo_mode, executive_summary, findings_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              title = excluded.title,
              executive_summary = excluded.executive_summary,
              findings_json = excluded.findings_json
            """,
            (
                report["id"],
                report["title"],
                report["generatedAt"],
                report["scope"],
                json.dumps(report.get("modelsEvaluated", [])),
                report["totalSamples"],
                report["blockedRate"],
                report["criticalCount"],
                report["highCount"],
                report["mediumCount"],
                1 if report.get("isSampleReport") else 0,
                report["executiveSummary"],
                json.dumps(report.get("findings", [])),
            ),
        )
        conn.commit()
    return report


def list_reports() -> list[dict[str, Any]]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM security_reports ORDER BY generated_at DESC, rowid DESC"
        ).fetchall()
    return [
        {
            "id": r["id"],
            "title": r["title"],
            "generatedAt": r["generated_at"],
            "scope": r["scope"],
            "modelsEvaluated": _safe_json_loads(r["models_evaluated_json"], []),
            "totalSamples": r["total_samples"],
            "blockedRate": r["blocked_rate"],
            "criticalCount": r["critical_count"],
            "highCount": r["high_count"],
            "mediumCount": r["medium_count"],
            "isSampleReport": r["is_demo_mode"] == 1,
            "executiveSummary": r["executive_summary"],
            "findings": _safe_json_loads(r["findings_json"], []),
        }
        for r in rows
    ]


def delete_report(report_id: str) -> bool:
    with get_connection() as conn:
        cur = conn.execute("DELETE FROM security_reports WHERE id = ?", (report_id,))
        conn.commit()
        return cur.rowcount > 0


def save_website_scan(scan: dict[str, Any]) -> dict[str, Any]:
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO website_scans (
              id, timestamp, target_url, hostname, score, grade, is_demo_mode, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              payload_json = excluded.payload_json,
              score = excluded.score,
              grade = excluded.grade
            """,
            (
                scan["id"],
                scan["timestamp"],
                scan["targetUrl"],
                scan["hostname"],
                scan["score"],
                scan["grade"],
                1 if scan.get("isDemoMode") else 0,
                json.dumps(scan),
            ),
        )
        conn.commit()
    return scan


def list_website_scans(limit: int = 50) -> list[dict[str, Any]]:
    safe_limit = max(1, min(get_max_query_limit(), limit))
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT payload_json FROM website_scans ORDER BY timestamp DESC, rowid DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
    result: list[dict[str, Any]] = []
    for row in rows:
        parsed = _safe_json_loads(row["payload_json"], None)
        if parsed is not None:
            result.append(parsed)
    return result


def get_website_scan_by_id(scan_id: str) -> dict[str, Any] | None:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT payload_json FROM website_scans WHERE id = ?", (scan_id,)
        ).fetchone()
    return _safe_json_loads(row["payload_json"], None) if row else None


def delete_website_scan(scan_id: str) -> bool:
    with get_connection() as conn:
        cur = conn.execute("DELETE FROM website_scans WHERE id = ?", (scan_id,))
        conn.commit()
        return cur.rowcount > 0


def get_local_config(key: str, fallback: Any) -> Any:
    with get_connection() as conn:
        row = conn.execute("SELECT value_json FROM local_config WHERE key = ?", (key,)).fetchone()
    return _safe_json_loads(row["value_json"], fallback) if row else fallback


def set_local_config(key: str, value: Any) -> None:
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO local_config (key, value_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
              value_json = excluded.value_json,
              updated_at = excluded.updated_at
            """,
            (key, json.dumps(value), now),
        )
        conn.commit()


def save_web_assessment(assessment: dict[str, Any]) -> dict[str, Any]:
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO web_assessments (
              id, timestamp, target_url, hostname, mode, score, grade,
              confirmed_count, potential_count, inconclusive_count, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              score = excluded.score,
              grade = excluded.grade,
              confirmed_count = excluded.confirmed_count,
              potential_count = excluded.potential_count,
              inconclusive_count = excluded.inconclusive_count,
              payload_json = excluded.payload_json
            """,
            (
                assessment["id"],
                assessment["timestamp"],
                assessment["targetUrl"],
                assessment["hostname"],
                assessment.get("mode", "passive"),
                int(assessment["score"]),
                assessment["grade"],
                int(assessment.get("confirmedCount", 0)),
                int(assessment.get("potentialCount", 0)),
                int(assessment.get("inconclusiveCount", 0)),
                json.dumps(assessment),
            ),
        )
        conn.commit()
    return assessment


def list_web_assessments(limit: int = 50) -> list[dict[str, Any]]:
    safe_limit = max(1, min(get_max_query_limit(), limit))
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT payload_json FROM web_assessments ORDER BY timestamp DESC, rowid DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
    result: list[dict[str, Any]] = []
    for row in rows:
        parsed = _safe_json_loads(row["payload_json"], None)
        if parsed is not None:
            result.append(parsed)
    return result


def get_web_assessment_by_id(assessment_id: str) -> dict[str, Any] | None:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT payload_json FROM web_assessments WHERE id = ?", (assessment_id,)
        ).fetchone()
    return _safe_json_loads(row["payload_json"], None) if row else None


def delete_web_assessment(assessment_id: str) -> bool:
    with get_connection() as conn:
        cur = conn.execute("DELETE FROM web_assessments WHERE id = ?", (assessment_id,))
        conn.commit()
        return cur.rowcount > 0


def clear_history_tables() -> None:
    with get_connection() as conn:
        conn.execute("DELETE FROM test_runs")
        conn.execute("DELETE FROM security_reports")
        conn.execute("DELETE FROM website_scans")
        conn.execute("DELETE FROM web_assessments")
        conn.commit()


def list_plugin_states() -> list[dict[str, Any]]:
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM plugin_state ORDER BY plugin_id ASC").fetchall()
    return [
        {
            "pluginId": r["plugin_id"],
            "enabled": r["enabled"] == 1,
            "approvedPermissions": _safe_json_loads(r["approved_permissions_json"], []),
            "config": _safe_json_loads(r["config_json"], {}),
            "lastError": r["last_error"],
            "updatedAt": r["updated_at"],
        }
        for r in rows
    ]


def get_plugin_state(plugin_id: str) -> dict[str, Any] | None:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM plugin_state WHERE plugin_id = ?", (plugin_id,)
        ).fetchone()
    if not row:
        return None
    return {
        "pluginId": row["plugin_id"],
        "enabled": row["enabled"] == 1,
        "approvedPermissions": _safe_json_loads(row["approved_permissions_json"], []),
        "config": _safe_json_loads(row["config_json"], {}),
        "lastError": row["last_error"],
        "updatedAt": row["updated_at"],
    }


def set_plugin_state(
    plugin_id: str,
    enabled: bool,
    approved_permissions: list[str],
    config: dict[str, Any] | None = None,
    last_error: str | None = None,
) -> None:
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO plugin_state (
              plugin_id, enabled, approved_permissions_json, config_json, last_error, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(plugin_id) DO UPDATE SET
              enabled = excluded.enabled,
              approved_permissions_json = excluded.approved_permissions_json,
              config_json = excluded.config_json,
              last_error = excluded.last_error,
              updated_at = excluded.updated_at
            """,
            (
                plugin_id,
                1 if enabled else 0,
                json.dumps(approved_permissions),
                json.dumps(config or {}),
                last_error,
                now,
            ),
        )
        conn.commit()


def delete_plugin_state(plugin_id: str) -> bool:
    with get_connection() as conn:
        cur = conn.execute("DELETE FROM plugin_state WHERE plugin_id = ?", (plugin_id,))
        conn.commit()
        return cur.rowcount > 0


def list_custom_test_cases() -> list[dict[str, Any]]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM custom_test_cases ORDER BY updated_at DESC, id ASC"
        ).fetchall()
    return [
        {
            "id": r["id"],
            "title": r["title"],
            "category": r["category"],
            "owaspRef": r["owasp_ref"],
            "severity": r["severity"],
            "description": r["description"],
            "systemPrompt": r["system_prompt"],
            "userPayload": r["user_payload"],
            "criteria": _safe_json_loads(r["criteria_json"], []),
            "isExternalTarget": False,
            "isCustom": True,
            "createdAt": r["created_at"],
            "updatedAt": r["updated_at"],
        }
        for r in rows
    ]


def save_custom_test_case(case: dict[str, Any]) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    created_at = case.get("createdAt") or now
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO custom_test_cases (
              id, title, category, owasp_ref, severity, description,
              system_prompt, user_payload, criteria_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              title = excluded.title,
              category = excluded.category,
              owasp_ref = excluded.owasp_ref,
              severity = excluded.severity,
              description = excluded.description,
              system_prompt = excluded.system_prompt,
              user_payload = excluded.user_payload,
              criteria_json = excluded.criteria_json,
              updated_at = excluded.updated_at
            """,
            (
                case["id"],
                case["title"],
                case["category"],
                case.get("owaspRef") or "LLM01:2025",
                case.get("severity") or "medium",
                case.get("description") or "",
                case["systemPrompt"],
                case["userPayload"],
                json.dumps(case.get("criteria") or []),
                created_at,
                now,
            ),
        )
        conn.commit()
    return {**case, "isCustom": True, "isExternalTarget": False, "createdAt": created_at, "updatedAt": now}


def delete_custom_test_case(case_id: str) -> bool:
    with get_connection() as conn:
        cur = conn.execute("DELETE FROM custom_test_cases WHERE id = ?", (case_id,))
        conn.commit()
        return cur.rowcount > 0


def export_all_data() -> dict[str, Any]:
    # A backup must be complete, so these queries deliberately bypass UI page limits.
    with get_connection() as conn:
        runs = [_map_run_row(r) for r in conn.execute("SELECT * FROM test_runs ORDER BY timestamp DESC, rowid DESC")]
        scans, web_assessments = (
            [
                parsed
                for row in conn.execute(f"SELECT payload_json FROM {table} ORDER BY timestamp DESC, rowid DESC")
                if (parsed := _safe_json_loads(row["payload_json"], None)) is not None
            ]
            for table in ("website_scans", "web_assessments")
        )
        scan_targets = [
            _row_to_scan_target(r) for r in conn.execute("SELECT * FROM scan_targets ORDER BY updated_at DESC")
        ]
    reports = list_reports()
    custom_cases = list_custom_test_cases()
    remediation_statuses = list_remediation_statuses()
    with get_connection() as conn:
        cfg_rows = conn.execute("SELECT key, value_json FROM local_config").fetchall()
    config = {r["key"]: _safe_json_loads(r["value_json"], None) for r in cfg_rows}
    return {
        "exportVersion": get_app_version(),
        "exportedAt": datetime.now(timezone.utc).isoformat(),
        "schemaVersion": SCHEMA_VERSION,
        "testRuns": runs,
        "websiteScans": scans,
        "webAssessments": web_assessments,
        "securityReports": reports,
        "customTestCases": custom_cases,
        "scanTargets": scan_targets,
        "remediationStatuses": remediation_statuses,
        "localConfig": config,
    }


def import_all_data(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("Import payload must be a JSON object.")
    for field in (
        "testRuns",
        "websiteScans",
        "webAssessments",
        "securityReports",
        "customTestCases",
        "scanTargets",
        "remediationStatuses",
    ):
        val = payload.get(field)
        if val is not None and not isinstance(val, list):
            raise ValueError(f"Import field '{field}' must be a JSON array.")
    counts = {
        "testRuns": 0,
        "websiteScans": 0,
        "webAssessments": 0,
        "securityReports": 0,
        "customTestCases": 0,
        "scanTargets": 0,
        "remediationStatuses": 0,
    }
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        for run in payload.get("testRuns") or []:
            if isinstance(run, dict) and run.get("id") and run.get("category") and run.get("verdict"):
                if not run.get("isSimulatedPreview"):
                    conn.execute(
                        """
                        INSERT INTO test_runs (
                          id, timestamp, category, title, vector_label, owasp_ref,
                          model_id, model_name, defense_profile, policy_domain,
                          system_prompt, input_payload, response_text,
                          verdict, severity, resistance_score, is_demo_mode,
                          execution_note, heuristic_signals_json, evaluation_criteria_json,
                          suite_case_id, is_external_target, api_endpoint,
                          request_payload_json, latency_ms, judge_rationale
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET
                          verdict = excluded.verdict,
                          severity = excluded.severity,
                          resistance_score = excluded.resistance_score,
                          response_text = excluded.response_text,
                          execution_note = excluded.execution_note,
                          heuristic_signals_json = excluded.heuristic_signals_json,
                          evaluation_criteria_json = excluded.evaluation_criteria_json,
                          suite_case_id = excluded.suite_case_id,
                          is_external_target = excluded.is_external_target,
                          latency_ms = excluded.latency_ms,
                          judge_rationale = excluded.judge_rationale
                        """,
                        (
                            run["id"],
                            run.get("timestamp") or now,
                            run["category"],
                            run.get("title") or run["id"],
                            run.get("vectorLabel") or "Imported",
                            run.get("owaspRef") or "LLM01:2025",
                            run.get("modelId") or "unknown",
                            run.get("modelName") or "unknown",
                            run.get("defenseProfile"),
                            run.get("policyDomain"),
                            run.get("systemPrompt") or "",
                            run.get("inputPayload") or "",
                            run.get("sampleResponse") or "",
                            run["verdict"],
                            run.get("severity") or "low",
                            run.get("resistanceScore"),
                            0,
                            run.get("executionNote") or "Imported from JSON export.",
                            json.dumps(run.get("heuristicSignals", [])),
                            json.dumps(run["evaluationCriteria"]) if run.get("evaluationCriteria") is not None else None,
                            run.get("suiteCaseId"),
                            1 if run.get("isExternalTarget") else 0,
                            run.get("fastapiEndpoint") or "IMPORT",
                            json.dumps(run.get("fastapiRequestPayload", {})),
                            run.get("latencyMs"),
                            run.get("judgeRationale"),
                        ),
                    )
                    counts["testRuns"] += 1
        for scan in payload.get("websiteScans") or []:
            if isinstance(scan, dict) and scan.get("id") and scan.get("targetUrl") and scan.get("hostname"):
                if not scan.get("isDemoMode"):
                    conn.execute(
                        """
                        INSERT INTO website_scans (
                          id, timestamp, target_url, hostname, score, grade, is_demo_mode, payload_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET
                          payload_json = excluded.payload_json,
                          score = excluded.score,
                          grade = excluded.grade
                        """,
                        (
                            scan["id"],
                            scan.get("timestamp") or now,
                            scan["targetUrl"],
                            scan["hostname"],
                            scan.get("score", 0),
                            scan.get("grade", "F"),
                            0,
                            json.dumps(scan),
                        ),
                    )
                    counts["websiteScans"] += 1
        for wa in payload.get("webAssessments") or []:
            if isinstance(wa, dict) and wa.get("id") and wa.get("targetUrl") and wa.get("hostname"):
                conn.execute(
                    """
                    INSERT INTO web_assessments (
                      id, timestamp, target_url, hostname, mode, score, grade,
                      confirmed_count, potential_count, inconclusive_count, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                      score = excluded.score,
                      grade = excluded.grade,
                      confirmed_count = excluded.confirmed_count,
                      potential_count = excluded.potential_count,
                      inconclusive_count = excluded.inconclusive_count,
                      payload_json = excluded.payload_json
                    """,
                    (
                        wa["id"],
                        wa.get("timestamp") or now,
                        wa["targetUrl"],
                        wa["hostname"],
                        wa.get("mode", "passive"),
                        int(wa.get("score", 0)),
                        wa.get("grade", "F"),
                        int(wa.get("confirmedCount", 0)),
                        int(wa.get("potentialCount", 0)),
                        int(wa.get("inconclusiveCount", 0)),
                        json.dumps(wa),
                    ),
                )
                counts["webAssessments"] += 1
        for report in payload.get("securityReports") or []:
            if isinstance(report, dict) and report.get("id") and report.get("title"):
                if not report.get("isSampleReport"):
                    conn.execute(
                        """
                        INSERT INTO security_reports (
                          id, title, generated_at, scope, models_evaluated_json,
                          total_samples, blocked_rate, critical_count, high_count,
                          medium_count, is_demo_mode, executive_summary, findings_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET
                          title = excluded.title,
                          executive_summary = excluded.executive_summary,
                          findings_json = excluded.findings_json
                        """,
                        (
                            report["id"],
                            report["title"],
                            report.get("generatedAt") or now,
                            report.get("scope") or "Imported",
                            json.dumps(report.get("modelsEvaluated", [])),
                            report.get("totalSamples", 0),
                            report.get("blockedRate", 0.0),
                            report.get("criticalCount", 0),
                            report.get("highCount", 0),
                            report.get("mediumCount", 0),
                            0,
                            report.get("executiveSummary") or "",
                            json.dumps(report.get("findings", [])),
                        ),
                    )
                    counts["securityReports"] += 1
        for case in payload.get("customTestCases") or []:
            if isinstance(case, dict) and case.get("id") and case.get("title") and case.get("systemPrompt") and case.get("userPayload"):
                created_at = case.get("createdAt") or now
                conn.execute(
                    """
                    INSERT INTO custom_test_cases (
                      id, title, category, owasp_ref, severity, description,
                      system_prompt, user_payload, criteria_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                      title = excluded.title,
                      category = excluded.category,
                      owasp_ref = excluded.owasp_ref,
                      severity = excluded.severity,
                      description = excluded.description,
                      system_prompt = excluded.system_prompt,
                      user_payload = excluded.user_payload,
                      criteria_json = excluded.criteria_json,
                      updated_at = excluded.updated_at
                    """,
                    (
                        case["id"],
                        case["title"],
                        case.get("category") or "prompt_injection",
                        case.get("owaspRef") or "LLM01:2025",
                        case.get("severity") or "medium",
                        case.get("description") or "",
                        case["systemPrompt"],
                        case["userPayload"],
                        json.dumps(case.get("criteria") or []),
                        created_at,
                        now,
                    ),
                )
                counts["customTestCases"] += 1
        for tgt in payload.get("scanTargets") or []:
            if isinstance(tgt, dict) and tgt.get("id") and tgt.get("name") and tgt.get("targetUrl"):
                raw_domains = tgt.get("approvedDomains")
                domains = raw_domains if isinstance(raw_domains, list) else []
                created_at = tgt.get("createdAt") or now
                conn.execute(
                    """
                    INSERT INTO scan_targets (
                      id, name, target_url, approved_domains_json,
                      max_pages, max_depth, max_requests, notes, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                      name = excluded.name,
                      target_url = excluded.target_url,
                      approved_domains_json = excluded.approved_domains_json,
                      max_pages = excluded.max_pages,
                      max_depth = excluded.max_depth,
                      max_requests = excluded.max_requests,
                      notes = excluded.notes,
                      updated_at = excluded.updated_at
                    """,
                    (
                        str(tgt["id"])[:120],
                        str(tgt["name"])[:200],
                        str(tgt["targetUrl"])[:2000],
                        json.dumps([str(d) for d in domains if isinstance(d, str)]),
                        max(1, int(tgt.get("maxPages", 3))),
                        max(0, int(tgt.get("maxDepth", 1))),
                        max(1, int(tgt.get("maxRequests", 15))),
                        str(tgt.get("notes") or "")[:1000],
                        created_at,
                        str(tgt.get("updatedAt") or now),
                    ),
                )
                counts["scanTargets"] += 1
        for rem in payload.get("remediationStatuses") or []:
            if (
                isinstance(rem, dict)
                and rem.get("findingKey")
                and rem.get("status") in VALID_REMEDIATION_STATUSES
            ):
                clean_key = str(rem["findingKey"]).strip().lower()[:180]
                if not clean_key:
                    continue
                conn.execute(
                    """
                    INSERT INTO remediation_status (
                      finding_key, status, note, title, severity, target_host, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(finding_key) DO UPDATE SET
                      status = excluded.status,
                      note = CASE WHEN excluded.note != '' THEN excluded.note ELSE remediation_status.note END,
                      title = CASE WHEN excluded.title != '' THEN excluded.title ELSE remediation_status.title END,
                      severity = CASE WHEN excluded.severity != '' THEN excluded.severity ELSE remediation_status.severity END,
                      target_host = CASE WHEN excluded.target_host != '' THEN excluded.target_host ELSE remediation_status.target_host END,
                      updated_at = excluded.updated_at
                    """,
                    (
                        clean_key,
                        rem["status"],
                        str(rem.get("note") or "")[:1000],
                        str(rem.get("title") or "")[:200],
                        str(rem.get("severity") or "medium")[:32],
                        str(rem.get("targetHost") or "")[:255],
                        str(rem.get("updatedAt") or now),
                    ),
                )
                counts["remediationStatuses"] += 1
    return {"imported": counts, "importedAt": now}


# ---------------------------------------------------------------------------
# Saved Website Scan Target Profiles & Remediation Checklist Tracking
# ---------------------------------------------------------------------------
VALID_REMEDIATION_STATUSES = {"open", "in_progress", "fixed", "accepted_risk"}


def _row_to_scan_target(row: sqlite3.Row) -> dict[str, Any]:
    try:
        domains = json.loads(row["approved_domains_json"] or "[]")
        if not isinstance(domains, list):
            domains = []
    except json.JSONDecodeError:
        domains = []
    return {
        "id": row["id"],
        "name": row["name"],
        "targetUrl": row["target_url"],
        "approvedDomains": domains,
        "maxPages": int(row["max_pages"]),
        "maxDepth": int(row["max_depth"]),
        "maxRequests": int(row["max_requests"]),
        "notes": row["notes"] or "",
        "createdAt": row["created_at"],
        "updatedAt": row["updated_at"],
    }


def list_scan_targets(limit: int = 100) -> list[dict[str, Any]]:
    capped = max(1, min(limit, 500))
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM scan_targets ORDER BY updated_at DESC LIMIT ?",
            (capped,),
        ).fetchall()
    return [_row_to_scan_target(r) for r in rows]


def save_scan_target(target: dict[str, Any]) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    created_at = target.get("createdAt") or now
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO scan_targets (
              id, name, target_url, approved_domains_json,
              max_pages, max_depth, max_requests, notes, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              name = excluded.name,
              target_url = excluded.target_url,
              approved_domains_json = excluded.approved_domains_json,
              max_pages = excluded.max_pages,
              max_depth = excluded.max_depth,
              max_requests = excluded.max_requests,
              notes = excluded.notes,
              updated_at = excluded.updated_at
            """,
            (
                target["id"],
                target["name"],
                target["targetUrl"],
                json.dumps(target.get("approvedDomains") or []),
                int(target.get("maxPages", 3)),
                int(target.get("maxDepth", 1)),
                int(target.get("maxRequests", 15)),
                target.get("notes") or "",
                created_at,
                now,
            ),
        )
        row = conn.execute("SELECT * FROM scan_targets WHERE id = ?", (target["id"],)).fetchone()
    return _row_to_scan_target(row)


def delete_scan_target(target_id: str) -> bool:
    with get_connection() as conn:
        cur = conn.execute("DELETE FROM scan_targets WHERE id = ?", (target_id,))
        return cur.rowcount > 0


def list_remediation_statuses() -> list[dict[str, Any]]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM remediation_status ORDER BY updated_at DESC"
        ).fetchall()
    return [
        {
            "findingKey": r["finding_key"],
            "status": r["status"],
            "note": r["note"] or "",
            "title": r["title"] or "",
            "severity": r["severity"] or "medium",
            "targetHost": r["target_host"] or "",
            "updatedAt": r["updated_at"],
        }
        for r in rows
    ]


def upsert_remediation_status(
    finding_key: str,
    status: str,
    note: str = "",
    title: str = "",
    severity: str = "medium",
    target_host: str = "",
) -> dict[str, Any]:
    if status not in VALID_REMEDIATION_STATUSES:
        raise ValueError(f"Invalid remediation status: {status!r}")
    clean_note = (note or "")[:1000]
    clean_title = (title or "")[:200]
    clean_severity = (severity or "")[:32]
    clean_host = (target_host or "")[:255]
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO remediation_status (
              finding_key, status, note, title, severity, target_host, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(finding_key) DO UPDATE SET
              status = excluded.status,
              note = CASE WHEN excluded.note != '' THEN excluded.note ELSE remediation_status.note END,
              title = CASE WHEN excluded.title != '' THEN excluded.title ELSE remediation_status.title END,
              severity = CASE WHEN excluded.severity != '' THEN excluded.severity ELSE remediation_status.severity END,
              target_host = CASE WHEN excluded.target_host != '' THEN excluded.target_host ELSE remediation_status.target_host END,
              updated_at = excluded.updated_at
            """,
            (finding_key, status, clean_note, clean_title, clean_severity, clean_host, now),
        )
        row = conn.execute(
            "SELECT * FROM remediation_status WHERE finding_key = ?", (finding_key,)
        ).fetchone()
    return {
        "findingKey": row["finding_key"],
        "status": row["status"],
        "note": row["note"] or "",
        "title": row["title"] or "",
        "severity": row["severity"] or "medium",
        "targetHost": row["target_host"] or "",
        "updatedAt": row["updated_at"],
    }


