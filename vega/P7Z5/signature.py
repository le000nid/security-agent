import hmac
import json
import sys
from pathlib import Path


def verify_tokens(data):
    tokens = data.get("tokens", [])
    if not tokens:
        return "TOKENS=NONE\nACCEPTED=NONE\n"

    request = data["signature_request"]
    key = request["key"].encode("utf-8")
    decisions = []
    accepted = []

    for index, token in enumerate(tokens, start=1):
        if (
            token["alg"] != "HS256"
            or token["subject"] != request["subject"]
            or token["scope"] != request["scope"]
        ):
            decisions.append("REJECT")
            continue

        message = "\n".join((token["subject"], token["scope"], token["payload"]))
        expected = hmac.new(key, message.encode("utf-8"), "sha256").hexdigest()
        if hmac.compare_digest(token["signature"].encode("utf-8"), expected.encode("ascii")):
            decisions.append("ACCEPT")
            accepted.append(str(index))
        else:
            decisions.append("REJECT")

    return f"TOKENS={','.join(decisions)}\nACCEPTED={','.join(accepted) or 'NONE'}\n"


def main():
    raw = b"" if sys.stdin.isatty() else sys.stdin.buffer.read()
    if not raw:
        raw = Path("input.txt").read_bytes()

    data = json.loads(raw.decode("utf-8-sig"))
    sys.stdout.buffer.write(verify_tokens(data).encode("utf-8"))


if __name__ == "__main__":
    main()
