import argparse
import json
import uuid

from dotenv import load_dotenv

from mcp_server.tools import access_control, headers

from .analyze import analyze
from .verify import record


def scan_headers_payload(url):
    final_url, status, findings = headers.scan(url)
    return {
        "result_id": uuid.uuid4().hex[:8],
        "tool": "scan_headers",
        "target": url,
        "final_url": final_url,
        "status": status,
        "findings": [finding.model_dump() for finding in findings],
    }


def access_control_payload(base_url, target_task):
    read_status, write_status, cross_status, vulnerable = access_control.check(base_url, target_task)
    return {
        "result_id": uuid.uuid4().hex[:8],
        "tool": "check_access_control",
        "target": base_url,
        "target_task": target_task,
        "read_status": read_status,
        "write_status": write_status,
        "cross_project_status": cross_status,
        "vulnerable": vulnerable,
    }


def print_payload(payload, show_raw):
    print()
    print("SecFlow workbench")
    print(f"Tool:    {payload['tool']}")
    print(f"Target:  {payload['target']}")
    if payload["tool"] == "scan_headers":
        print(f"Final:   {payload['final_url']}  (status {payload['status']})")
        findings = payload["findings"]
        print()
        print(f"Findings ({len(findings)}):")
        if not findings:
            print("  none")
        else:
            subjects = [f["header"] if f.get("header") else f"cookie {f['cookie']}" for f in findings]
            type_width = max(len(f["type"]) for f in findings)
            sub_width = max(len(s) for s in subjects)
            for finding, subject in zip(findings, subjects):
                detail = finding.get("detail") or ""
                print(f"  {finding['type'].ljust(type_width)}  {subject.ljust(sub_width)}  {detail}")
    else:
        print(f"Task:    {payload['target_task']}")
        print()
        rows = [
            ("read status", payload["read_status"]),
            ("write status", payload["write_status"]),
            ("cross-project status", payload["cross_project_status"]),
            ("vulnerable", "yes" if payload["vulnerable"] else "no"),
        ]
        width = max(len(label) for label, _ in rows)
        for label, value in rows:
            print(f"  {label.ljust(width)}  {value}")
    if show_raw:
        print()
        print("Raw tool output:")
        print(json.dumps(payload, indent=2))


def review(result_id, proposal):
    print()
    print("AI finding")
    print("=" * 40)
    print(proposal)
    print("=" * 40)
    answer = input("accept / reject / skip? ").strip().lower()
    if answer in ("accept", "a"):
        record(result_id, proposal, "accept", input("note (optional): ").strip())
        print("recorded: accepted")
    elif answer in ("reject", "r"):
        record(result_id, proposal, "reject", input("why rejected: ").strip())
        print("recorded: rejected")
    else:
        print("skipped, not recorded")


def main(argv=None):
    load_dotenv()
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--raw", action="store_true", help="also print the raw tool output JSON")
    common.add_argument("--no-ai", action="store_true", help="run the tool and print findings only, skip the AI analysis")

    parser = argparse.ArgumentParser(description="Run a SecFlow tool, get an AI finding, verify it, log it.")
    sub = parser.add_subparsers(dest="tool", required=True)
    headers_parser = sub.add_parser("headers", parents=[common])
    headers_parser.add_argument("url")
    access_parser = sub.add_parser("access-control", parents=[common])
    access_parser.add_argument("base_url")
    access_parser.add_argument("--task", type=int, default=3)
    args = parser.parse_args(argv)

    if args.tool == "headers":
        payload = scan_headers_payload(args.url)
    else:
        payload = access_control_payload(args.base_url, args.task)

    print_payload(payload, args.raw)
    if args.no_ai:
        return
    proposal = analyze(json.dumps(payload, indent=2))
    review(payload["result_id"], proposal)


if __name__ == "__main__":
    main()
