import ipaddress
import socket

import pytest

from ruprobe_bot.settings import Settings


def pytest_configure(config):
    guard = pytest.MonkeyPatch()
    config.add_cleanup(guard.undo)
    guard.setitem(Settings.model_config, 'env_file', None)

    def local_only(method):
        def guarded(sock, address):
            if sock.family in (socket.AF_INET, socket.AF_INET6):
                if not ipaddress.ip_address(address[0]).is_loopback:
                    raise AssertionError('External connection disabled')
            return method(sock, address)
        return guarded

    for name in ('connect', 'connect_ex'):
        guard.setattr(socket.socket, name, local_only(getattr(socket.socket, name)))
