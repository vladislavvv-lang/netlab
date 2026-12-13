"""Командная строка на хранилище в памяти: вместо подключения к SQL Server команды получают InMemoryRepository.
Команды, которым нужны SQL-запросы отчётов (report, export1c), проверяются в test_integration_mssql.py."""
import pytest

from app import exchange, main, spof
from app.repository import InMemoryRepository
from tests.conftest import ROOT, STAND


@pytest.fixture
def cli(monkeypatch, repo):
    monkeypatch.setattr(main, "repo_for", lambda settings: repo)
    return repo


def test_spof_command_prints_full_report(cli, capsys):
    main.main(["spof"])
    out = capsys.readouterr().out
    assert out == spof.render_text(spof.build(STAND))
    assert "единых точек отказа 7" in out and "Парные отказы" in out


def test_spof_command_sees_link_switched_off(cli, capsys):
    cli.set_link_enabled(3, False)
    main.main(["spof"])
    out = capsys.readouterr().out
    assert "Уже отключены и считаются отказавшими: DIST-1 – DIST-2." in out and "единых точек отказа 9" in out


def test_run_command_strict_fails_on_guest_acl_defect(cli, capsys):
    with pytest.raises(SystemExit) as exc:
        main.main(["run", "--strict"])
    assert exc.value.code == 1
    out = capsys.readouterr().out
    assert "сценариев 30, пройдено 27, провалено 3, ошибок 0" in out and "FAIL ACL-07" in out


def test_run_command_after_fix_passes(cli, capsys):
    cli.delete_acl_entry("DIST-1", 10)
    main.main(["run", "--strict"])
    assert "пройдено 30, провалено 0" in capsys.readouterr().out


def test_config_command_and_diff_with_golden_file(cli, capsys, tmp_path):
    main.main(["config", "fw-1"])
    text = capsys.readouterr().out
    assert text.startswith("! FW-1") and "ip access-group INTERNET-IN in" in text
    golden = tmp_path / "FW-1.cfg"
    golden.write_text(text, encoding="utf-8")
    main.main(["config", "FW-1", "--diff", str(golden)])
    assert capsys.readouterr().out == "отличий от эталона нет\n"
    golden.write_text(text.replace("transport input ssh", "transport input telnet"), encoding="utf-8")
    main.main(["config", "FW-1", "--diff", str(golden)])
    assert "+ transport input ssh" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="устройства nope нет на стенде"):
        main.main(["config", "nope"])


def test_load_simulate_and_import_commands(monkeypatch, caplog):
    repo = InMemoryRepository(STAND)
    monkeypatch.setattr(main, "repo_for", lambda settings: repo)
    caplog.set_level("INFO")
    main.main(["load", "--file", str(ROOT / "scenarios" / "draft.json")])
    assert len(repo.scenarios()) == 1 and len(repo.rejected) == 4
    main.main(["simulate", "--count", "40", "--seed", "3"])
    assert 0 < len(repo.flows) <= 40
    main.main(["import1c", "--file", str(ROOT / "exchange" / exchange.DEVICES_FILE)])
    assert "ACC-4" in repo.devices
    assert "справочник spravochnik_oborudovaniya.csv: добавлено 1, обновлено 7, отклонено 2" in caplog.text
