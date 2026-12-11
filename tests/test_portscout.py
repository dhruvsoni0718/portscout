import socket
import threading

import pytest

from portscout import parse_ports, scan, scan_port


def test_parse_list():
    assert parse_ports("22,80,443") == [22, 80, 443]


def test_parse_range():
    assert parse_ports("1-5") == [1, 2, 3, 4, 5]


def test_parse_drops_out_of_range():
    assert parse_ports("0,65535,65536") == [65535]


def test_parse_invalid_raises():
    with pytest.raises(ValueError):
        parse_ports("abc")


@pytest.fixture
def server():
    """A tiny local server that sends a banner, on a free port."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]

    def serve():
        conn, _ = srv.accept()
        conn.sendall(b"SSH-2.0-TestServer\r\n")
        conn.close()

    threading.Thread(target=serve, daemon=True).start()
    yield port
    srv.close()


def test_scan_port_open_with_banner(server):
    assert scan_port("127.0.0.1", server) == (server, "SSH-2.0-TestServer")


def test_scan_port_closed():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # nothing is listening on this port now
    assert scan_port("127.0.0.1", port) is None


def test_scan_finds_open_port(server):
    results = scan("127.0.0.1", [server])
    assert [r["port"] for r in results] == [server]