"""Defensive examples paired with the static scanner fixtures."""

import ipaddress
import subprocess

from vega.common.workshops.input_policy import decode_preferences


def process_argument(request):
    address = str(ipaddress.ip_address(request.args.get("address")))
    args = ["ping", "-c", "1", address]
    # ok: python-subprocess-untrusted-arguments
    return subprocess.run(args, check=True)


def search_filter(request, cursor):
    query = request.args.get("query")
    # ok: python-sql-tainted-execute
    return cursor.execute(
        "SELECT name FROM inventory WHERE name = %s ORDER BY name", (query,)
    )


def search_sort(request, cursor):
    query = request.args.get("query")
    order = "created_at" if request.args.get("sort") == "newest" else "name"
    statement = f"SELECT name FROM inventory WHERE name = %s ORDER BY {order}"
    # ok: python-sql-tainted-execute
    return cursor.execute(statement, (query,))


def load_preferences(data):
    # ok: python-unsafe-pickle-deserialization
    return decode_preferences(data)
