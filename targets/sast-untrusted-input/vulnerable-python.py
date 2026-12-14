"""Static scanner fixtures. This module has no entry point or routes."""

import pickle
import subprocess


def process_argument(request):
    address = request.args.get("address")
    args = ["ping", "-c", "1", address]
    # ruleid: python-subprocess-untrusted-arguments
    return subprocess.run(args, check=True)


def search_filter(request, cursor):
    query = request.args.get("query")
    statement = f"SELECT name FROM inventory WHERE name = '{query}' ORDER BY name"
    # ruleid: python-sql-tainted-execute
    return cursor.execute(statement)


def search_sort(request, cursor):
    query = request.args.get("query")
    order = request.args.get("sort")
    statement = f"SELECT name FROM inventory WHERE name = %s ORDER BY {order}"
    # ruleid: python-sql-tainted-execute
    return cursor.execute(statement, (query,))


def load_preferences(request):
    # ruleid: python-unsafe-pickle-deserialization
    return pickle.loads(request.get_data())
