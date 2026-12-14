import ipaddress
import socket

import pytest

from ruprobe_bot.settings import Settings


def pytest_configure(config):
    guard = pytest.MonkeyPatch()
    config.add_cleanup(guard.undo)
    guard.setitem(Settings.model_config, 'env_file', None)

    def check_host(host):
        try:
            if ipaddress.ip_address(host).is_loopback:
                return
        except ValueError:
            pass
        raise AssertionError('External connection disabled')

    def local_only(method):
        def guarded(sock, *args):
            if sock.family in (socket.AF_INET, socket.AF_INET6):
                check_host(args[-1][0])
            return method(sock, *args)
        return guarded

    for name in ('connect', 'connect_ex', 'sendto'):
        guard.setattr(socket.socket, name, local_only(getattr(socket.socket, name)))

    resolve = socket.getaddrinfo

    def numeric_only(host, port, family=0, type=0, proto=0, flags=0):
        if host is not None:
            check_host(host)
        return resolve(host, port, family, type, proto, flags | socket.AI_NUMERICHOST)

    def no_dns(*args, **kwargs):
        raise AssertionError('DNS disabled')

    guard.setattr(socket, 'getaddrinfo', numeric_only)
    for name in ('gethostbyname', 'gethostbyname_ex', 'gethostbyaddr', 'getnameinfo'):
        guard.setattr(socket, name, no_dns)
