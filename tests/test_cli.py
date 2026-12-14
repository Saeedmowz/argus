import pytest
from argus.cli import build_parser

def test_safe_dashboard_defaults():
    args=build_parser().parse_args(["dashboard"])
    assert args.host == "127.0.0.1" and args.port == 5000 and args.speed == 1.0

@pytest.mark.parametrize("speed",["0","-1","nan","inf"])
def test_speed_validation(speed):
    with pytest.raises(SystemExit): build_parser().parse_args(["run","--speed",speed])

@pytest.mark.parametrize("port",["0","65536","invalid"])
def test_port_validation(port):
    with pytest.raises(SystemExit): build_parser().parse_args(["dashboard","--port",port])
