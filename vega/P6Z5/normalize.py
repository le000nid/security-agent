import json
import sys


def confirmed_ids(report):
    """Return unique confirmed finding IDs in ASCII order."""
    return sorted({
        finding["id"]
        for finding in report["findings"]
        if finding["confirmed"] is True
    })


def format_findings(report):
    ids = confirmed_ids(report)
    return ",".join(ids) if ids else "NONE"


if __name__ == "__main__":
    report = json.load(sys.stdin)
    ids = confirmed_ids(report)
    if ids:
        for finding_id in ids:
            print(finding_id)
    else:
        print("NONE")