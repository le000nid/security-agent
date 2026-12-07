import json
import sys
from collections import defaultdict, deque
from pathlib import Path


def rate_limits(data):
    events = data.get("rate_events", [])
    if not events:
        return "LIMITS=NONE\nACTIVE=NONE\n"

    policy = data["rate_policy"]
    capacity = policy["max"]
    window = policy["window"]
    histories = defaultdict(deque)
    decisions = []

    for event in events:
        timestamp = event["time"]
        history = histories[event["actor"], event["action"]]
        cutoff = timestamp - window
        while history and history[0] <= cutoff:
            history.popleft()

        if len(history) < capacity:
            history.append(timestamp)
            decisions.append("ALLOW")
        else:
            decisions.append("BLOCK")

    final_cutoff = events[-1]["time"] - window
    active = []
    for (actor, action), history in histories.items():
        count = sum(timestamp > final_cutoff for timestamp in history)
        if count:
            active.append((f"{actor}/{action}", count))

    active_line = ",".join(f"{pair}:{count}" for pair, count in sorted(active))
    return f"LIMITS={','.join(decisions)}\nACTIVE={active_line or 'NONE'}\n"


def main():
    raw = b"" if sys.stdin.isatty() else sys.stdin.buffer.read()
    if not raw:
        raw = Path("input.txt").read_bytes()

    data = json.loads(raw.decode("utf-8-sig"))
    sys.stdout.buffer.write(rate_limits(data).encode("utf-8"))


if __name__ == "__main__":
    main()
