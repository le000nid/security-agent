import json
import sys


def aaaaa(data: dict) -> tuple[str, int]:
    resources = {}
    for res in data.get("resources", []):
        res_id = res.get("id")
        if res_id is not None:
            resources[res_id] = {
                "owner": res.get("owner"),
                "body": res.get("body", ""),
                "public": bool(res.get("public", False)),
            }

    authorized_cache: dict[tuple[str, str], str] = {}
    answers: list[str] = []
    hits = 0

    for req in data.get("requests", []):
        actor = req.get("actor", "")
        res_id = req.get("resource", "")

        if res_id not in resources:
            answers.append("NOT_FOUND")
            continue

        resource = resources[res_id]

        if not resource["public"] and actor != resource["owner"]:
            answers.append("DENIED")
            continue

        cache_key = (actor, res_id)
        if cache_key in authorized_cache:
            hits += 1
            answers.append(authorized_cache[cache_key])
        else:
            trusted_body = str(resource["body"])
            authorized_cache[cache_key] = trusted_body
            answers.append(trusted_body)

    cache_line = ",".join(answers) if answers else "NONE"
    return cache_line, hits


def main() -> None:
    raw = sys.stdin.read()
    data = json.loads(raw) if raw.strip() else {}
    cache_line, hits = aaaaa(data)
    print(f"CACHE={cache_line}")
    print(f"HITS={hits}")


if __name__ == "__main__":
    main()
