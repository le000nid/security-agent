import json
import re
import sys

NAME_RE = re.compile(r"[A-Za-z ]{1,20}\Z", re.ASCII)
LOCAL_RE = re.compile(r"[a-z0-9._-]{1,16}\Z", re.ASCII)
DOMAIN_RE = re.compile(r"[a-z0-9.-]{1,16}\Z", re.ASCII)
ALLOWED_KEYS = {"name", "email"}


def is_valid_email(value: object) -> bool:
    if not isinstance(value, str) or value.count("@") != 1:
        return False
    local, domain = value.split("@")
    return bool(LOCAL_RE.fullmatch(local) and DOMAIN_RE.fullmatch(domain))


def validate_patch_data(data_obj: object) -> bool:
    if not isinstance(data_obj, dict):
        return False
    for key, val in data_obj.items():
        if key not in ALLOWED_KEYS:
            return False
        if key == "name":
            if not isinstance(val, str) or NAME_RE.fullmatch(val) is None:
                return False
        elif key == "email":
            if not is_valid_email(val):
                return False
    return True


def solve(payload: dict) -> tuple[str, str]:
    profiles = {}
    for item in payload.get("profiles", []):
        if not isinstance(item, dict):
            continue
        pid = item.get("id")
        if pid is not None:
            profiles[str(pid)] = {
                "name": str(item.get("name", "")),
                "email": str(item.get("email", "")),
                "role": str(item.get("role", "")),
                "quota": item.get("quota", 0),
            }

    results: list[str] = []

    for patch in payload.get("patches", []):
        if not isinstance(patch, dict):
            continue
        actor = patch.get("actor")
        target = patch.get("target")
        patch_data = patch.get("data")

        # 1. Неизвестный target -> UNKNOWN
        if not isinstance(target, str) or target not in profiles:
            results.append("UNKNOWN")
            continue

        # 2. actor не равен target с учётом регистра -> DENIED
        if not isinstance(actor, str) or actor != target:
            results.append("DENIED")
            continue

        # 3. Атомарная проверка всех ключей и значений в data -> INVALID при любой ошибке
        if not validate_patch_data(patch_data):
            results.append("INVALID")
            continue

        # 4. Применяем все разрешённые изменения целиком (пустой data допустим и даёт OK)
        profile = profiles[target]
        if "name" in patch_data:
            profile["name"] = patch_data["name"]
        if "email" in patch_data:
            profile["email"] = patch_data["email"]
        results.append("OK")

    patches_line = ",".join(results) if results else "NONE"

    final_profiles = [
        f"{pid}:{profiles[pid]['name']}:{profiles[pid]['email']}:{profiles[pid]['role']}:{profiles[pid]['quota']}"
        for pid in sorted(profiles.keys())
    ]
    profiles_line = ",".join(final_profiles) if final_profiles else "NONE"

    return patches_line, profiles_line


def main() -> None:
    raw = sys.stdin.read()
    payload = json.loads(raw) if raw.strip() else {}
    patches_line, profiles_line = solve(payload)
    print(f"PATCHES={patches_line}")
    print(f"PROFILES={profiles_line}")


if __name__ == "__main__":
    main()