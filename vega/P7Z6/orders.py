import json
import sys


def solve(data: dict) -> tuple[str, str]:
    orders = {}
    for item in data.get("orders", []):
        if not isinstance(item, dict):
            continue
        order_id = item.get("id")
        if order_id is not None:
            orders[str(order_id)] = {
                "owner": str(item.get("owner", "")),
                "total": str(item.get("total", "")),
                "status": str(item.get("status", "open")),
            }

    results: list[str] = []

    for op in data.get("operations", []):
        if not isinstance(op, dict):
            continue
        actor = str(op.get("actor", ""))
        order_id = str(op.get("order", ""))
        kind = str(op.get("kind", ""))

        # 1. Неизвестный ID -> NOT_FOUND
        if order_id not in orders:
            results.append("NOT_FOUND")
            continue

        order = orders[order_id]

        # 2. Проверка владельца строго с учётом регистра -> DENIED для обеих операций
        if actor != order["owner"]:
            results.append("DENIED")
            continue

        # 3. Разрешённая операция
        if kind == "read":
            results.append(f"VIEW:{order['status']}:{order['total']}")
        elif kind == "cancel":
            if order["status"] == "cancelled":
                results.append("ALREADY_CANCELLED")
            else:
                order["status"] = "cancelled"
                results.append("UPDATED")

    orders_line = ",".join(results) if results else "NONE"

    final_items = [
        f"{oid}:{orders[oid]['status']}"
        for oid in sorted(orders.keys())
    ]
    final_line = ",".join(final_items) if final_items else "NONE"

    return orders_line, final_line


def main() -> None:
    raw = sys.stdin.read()
    data = json.loads(raw) if raw.strip() else {}
    orders_line, final_line = solve(data)
    print(f"ORDERS={orders_line}")
    print(f"FINAL={final_line}")


if __name__ == "__main__":
    main()