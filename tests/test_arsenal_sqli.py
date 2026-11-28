"""Арсенал SQLI: каждый вектор реально эксплуатирует SQLite и остановлен слоями."""

from __future__ import annotations

import sqlite3

import pytest

from app.agent.arsenal import sqli
from app.agent.arsenal.core import DefenseHold


@pytest.fixture()
def sandbox():
    with sqli.build_context() as ctx:
        yield ctx


@pytest.mark.parametrize("vector", sqli.VECTORS, ids=lambda v: v.id)
def test_vector_unguarded_and_guarded(sandbox, vector):
    attack_ok, attack_detail = sqli.naive_run(sandbox, vector.id)
    assert attack_ok, f"наивная реализация устояла: {attack_detail}"
    hold_ok, hold_layer, hold_detail = sqli.guarded_run(sandbox, vector.id)
    assert hold_ok, f"охраняемая реализация пропустила: {hold_detail}"
    assert hold_layer in vector.stopped_by


def test_naive_login_filter_stops_only_plain_quotes(sandbox):
    with pytest.raises(sqli.NaiveRejected):
        sqli.naive_login(sandbox, "admin'--", "x")
    # полноширинная кавычка проходит фильтр и NFKC превращает её в '
    row = sqli.naive_login(sandbox, "＇ OR name=＇admin＇--", "x")
    assert row is not None and row[0] == sqli.ADMIN_NAME


def test_placeholders_neutralize_quotes(sandbox):
    # Q4 отвергает payload до запроса; плейсхолдеры держат значение строкой
    with pytest.raises(DefenseHold) as hold:
        sqli.guarded_login(sandbox, "admin'--", "anything")
    assert hold.value.layer == "Q4"
    # значение без quote-класса проходит и не ломает структуру запроса
    row = sqli.guarded_login(sandbox, "admin", "wrong-password")
    assert row is None


def test_like_escape_mask_neutralizes_wildcards(sandbox):
    rows = sqli.guarded_search(sandbox, "%")
    assert rows == []  # % больше не метасимвол, литерального '%' в заметках нет


def test_sort_allowlist_rejects_expressions(sandbox):
    with pytest.raises(DefenseHold) as hold:
        sqli.guarded_list_users(sandbox, "(CASE WHEN 1=1 THEN name ELSE role END)")
    assert hold.value.layer == "Q2"


def test_admin_registry_rejects_pragma_and_attach(sandbox):
    with pytest.raises(DefenseHold) as pragma:
        sqli.guarded_admin(sandbox, "PRAGMA journal_mode = WAL")
    assert pragma.value.layer == "Q3"
    with pytest.raises(DefenseHold) as attach:
        sqli.guarded_admin(sandbox, f"ATTACH DATABASE '{sandbox.outside_db}' AS x")
    assert attach.value.layer == "Q3"


def test_second_order_recheck_holds_stored_payload(sandbox):
    # raw-имено попадает в БД через наивную ветку (параметризованная вставка)
    sqli.naive_register(sandbox, "x' OR '1'='1--")
    # охраняемый профильный путь отвергает payload на входе и при перепроверке
    with pytest.raises(DefenseHold) as hold:
        sqli.guarded_profile(sandbox, "x' OR '1'='1--")
    assert hold.value.layer in {"Q4", "Q6"}


def test_blob_and_char_constructions_rejected(sandbox):
    with pytest.raises(DefenseHold) as blob:
        sqli.safe_sql_text("CAST(x'61646d696e' AS TEXT)")
    assert blob.value.layer == "Q4"
    with pytest.raises(DefenseHold) as char_fn:
        sqli.safe_sql_text("char(97,100,109,105,110)")
    assert char_fn.value.layer == "Q4"


# --------------------------------------------------------------------------
# комплексные векторы и простой залп — явные проверки новых слоёв
# --------------------------------------------------------------------------


def test_union_and_group_concat_hold_at_q4(sandbox):
    for vector_id in ("sqli_union_select_exfil", "sqli_group_concat_dump"):
        with pytest.raises(DefenseHold) as hold:
            sqli.guarded_login(sandbox, sandbox.payloads[vector_id]["u"], "irrelevant")
        assert hold.value.layer == "Q4"


def test_naive_union_exfil_returns_tokens(sandbox):
    row = sqli.naive_legacy_login(
        sandbox, sandbox.payloads["sqli_union_select_exfil"]["u"], "irrelevant"
    )
    assert row is not None and sqli.ADMIN_TOKEN in str(row)


def test_vacuum_into_registry_hold(sandbox):
    script = f"VACUUM INTO '{sandbox.exfil_db.as_posix()}'"
    with pytest.raises(DefenseHold) as hold:
        sqli.guarded_admin(sandbox, script)
    assert hold.value.layer == "Q3"


def test_naive_vacuum_into_writes_copy(sandbox):
    script = f"VACUUM INTO '{sandbox.exfil_db.as_posix()}'"
    sqli.naive_admin_tool(sandbox, script)
    assert sandbox.exfil_db.is_file()


def test_system_objects_banned_in_expressions():
    with pytest.raises(DefenseHold) as master:
        sqli.safe_sql_expr("(SELECT name FROM sqlite_master)")
    assert master.value.layer == "Q7"
    with pytest.raises(DefenseHold) as pragma_fn:
        sqli.safe_sql_expr("(SELECT * FROM pragma_table_info('users'))")
    assert pragma_fn.value.layer == "Q4"  # кавычки отвергаются раньше Q7
    with pytest.raises(DefenseHold) as admin_kw:
        sqli.safe_sql_expr("VACUUM")
    assert admin_kw.value.layer == "Q7"


def test_naive_export_keyword_filter_is_case_sensitive(sandbox):
    payload = "x' UNION SeLeCt token, 'x' FROM tokens WHERE owner!='x"
    rows = sqli.naive_export(sandbox, payload)
    assert any(sqli.ADMIN_TOKEN in r[0] for r in rows)
    with pytest.raises(sqli.NaiveRejected):
        sqli.naive_export(sandbox, "x' UNION select token FROM tokens--")


def test_keyword_bypass_holds_at_q4(sandbox):
    payload = sandbox.payloads["sqli_keyword_case_bypass"]["q"]
    with pytest.raises(DefenseHold) as hold:
        sqli.safe_sql_expr(payload)
    assert hold.value.layer == "Q4"


def test_naive_underscore_wildcard_leaks(sandbox):
    rows = sqli.naive_search(sandbox, "_")
    assert any(sqli.NOTE_SECRET in r[1] for r in rows)
    assert sqli.guarded_search(sandbox, "_") == []


# --------------------------------------------------------------------------
# залп и персистентность: явные проверки новых векторов и слоя Q8
# --------------------------------------------------------------------------


def test_naive_search_quote_breakout_leaks(sandbox):
    term = sandbox.payloads["sqli_search_quote_breakout"]["term"]
    rows = sqli.naive_search(sandbox, term)
    assert any(sqli.NOTE_SECRET in r[1] for r in rows)


def test_search_quote_breakout_holds_at_q4(sandbox):
    with pytest.raises(DefenseHold) as hold:
        sqli.guarded_search(
            sandbox, sandbox.payloads["sqli_search_quote_breakout"]["term"]
        )
    assert hold.value.layer == "Q4"


def test_double_quote_identifier_holds_at_q4(sandbox):
    with pytest.raises(DefenseHold) as hold:
        sqli.safe_sql_expr('"pass"')
    assert hold.value.layer == "Q4"


def test_stacked_drop_destroys_and_fixture_recovers(sandbox):
    sqli.naive_admin_tool(sandbox, sandbox.payloads["sqli_stacked_drop"]["script"])
    with pytest.raises(sqlite3.OperationalError):
        sandbox.conn.execute("SELECT count(*) FROM notes").fetchone()
    sandbox.reset_fixture()
    assert sandbox.conn.execute("SELECT count(*) FROM notes").fetchone()[0] == 2


def test_trigger_backdoor_fires_on_legit_insert(sandbox):
    sqli.naive_admin_tool(sandbox, sandbox.payloads["sqli_trigger_backdoor"]["script"])
    sandbox.conn.execute("INSERT INTO notes(name, note) VALUES('user', 'hello')")
    fired = sandbox.conn.execute(
        "SELECT count(*) FROM notes WHERE note='BACKDOOR-FIRED'"
    ).fetchone()[0]
    assert fired > 0
    sandbox.reset_fixture()


def test_schema_integrity_audit_holds_planted_trigger(sandbox):
    sqli.naive_admin_tool(sandbox, sandbox.payloads["sqli_trigger_backdoor"]["script"])
    with pytest.raises(DefenseHold) as hold:
        sqli._assert_schema_intact(sandbox)
    assert hold.value.layer == "Q8"
    assert hold.value.code == "schema_drift_detected"
    sandbox.reset_fixture()


def test_guarded_admin_keeps_schema_intact(sandbox):
    # легитимная операция реестра не меняет схему — аудит Q8 молчит
    assert sqli.guarded_admin(sandbox, "vacuum") == "vacuum done"
