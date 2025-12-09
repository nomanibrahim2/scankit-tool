import pytest
from scankit.core.targets import TargetParser

def test_parse_single_ip():
    targets = TargetParser.parse(["192.168.1.1"])
    assert targets == ["192.168.1.1"]

def test_parse_cidr():
    # Small CIDR
    targets = TargetParser.parse(["192.168.1.0/30"])
    # .0, .1, .2, .3
    assert len(targets) == 4
    assert "192.168.1.1" in targets

def test_deduplication():
    targets = TargetParser.parse(["10.0.0.1", "10.0.0.1"])
    assert len(targets) == 1

def test_file_input(tmp_path):
    f = tmp_path / "targets.txt"
    f.write_text("10.0.0.1\n# Comment\n10.0.0.2")
    targets = TargetParser.parse([str(f)])
    assert len(targets) == 2
    assert "10.0.0.1" in targets
    assert "10.0.0.2" in targets
