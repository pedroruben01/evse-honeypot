import os

from evse_bridge.follow import FileFollower


def write(path, text, mode="a"):
    with open(path, mode, encoding="utf-8") as fh:
        fh.write(text)


def test_reads_only_complete_lines(tmp_path):
    log = tmp_path / "a.log"
    f = FileFollower(str(log))
    assert f.read_lines() == []  # file does not exist yet
    write(log, "one\ntw")
    assert f.read_lines() == ["one"]
    write(log, "o\nthree\n")
    assert f.read_lines() == ["two", "three"]


def test_survives_rotation_and_truncation(tmp_path):
    log = tmp_path / "a.log"
    write(log, "1\n2\n")
    f = FileFollower(str(log))
    assert f.read_lines() == ["1", "2"]
    write(log, "3\n")
    os.rename(log, tmp_path / "a.log.1")
    write(log, "4\n", "w")
    assert f.read_lines() == ["3", "4"]
    write(log, "", "w")  # truncated in place
    write(log, "5\n")
    assert f.read_lines() == ["5"]


def test_resumes_from_saved_state_without_duplicates(tmp_path):
    log = tmp_path / "a.log"
    write(log, "1\n2\n")
    f = FileFollower(str(log))
    assert f.read_lines() == ["1", "2"]
    state = f.state()
    f.close()
    write(log, "3\n")
    again = FileFollower(str(log), state)
    assert again.read_lines() == ["3"]


def test_drops_oversized_lines(tmp_path):
    log = tmp_path / "a.log"
    write(log, "x" * 100 + "\nok\n")
    f = FileFollower(str(log), max_line=50)
    assert f.read_lines() == ["ok"]
    assert f.dropped_lines == 1
