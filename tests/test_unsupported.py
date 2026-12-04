"""A kernel without kernel TLS (Debian 11: CONFIG_TLS not set) gives no rows and one clear message, not an
exception; a kernel with it never prints that message."""
from conftest import KTLS, needs_sample, vol_full

MSG = 'no "tls" in tcp_ulp_list'


@needs_sample
def test_message_only_without_ktls():
    for plugin in ("linux.ktls.Sessions", "linux.ktls.Keys"):
        rows, err = vol_full(plugin)
        if KTLS:
            assert rows and MSG not in err
        else:
            assert rows == [] and MSG in err, err


@needs_sample
def test_no_rows_with_ktls_is_not_reported_as_missing():
    """--pid 1 (init has no kTLS socket): no rows, and on a kTLS kernel the walk of tcp_ulp_list finds "tls"."""
    rows, err = vol_full("linux.ktls.Sessions", "--pid", "1")
    assert rows == []
    assert (MSG in err) == (not KTLS), err
