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


def review(result_id, proposal):
    print("\n----- proposed finding -----")
    print(proposal)
    print("----------------------------")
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
    parser = argparse.ArgumentParser(description="Run a SecFlow tool, get an AI finding, verify it, log it.")
    sub = parser.add_subparsers(dest="tool", required=True)
    headers_parser = sub.add_parser("headers")
    headers_parser.add_argument("url")
    access_parser = sub.add_parser("access-control")
    access_parser.add_argument("base_url")
    access_parser.add_argument("--task", type=int, default=3)
    args = parser.parse_args(argv)

    if args.tool == "headers":
        payload = scan_headers_payload(args.url)
    else:
        payload = access_control_payload(args.base_url, args.task)

    result_json = json.dumps(payload, indent=2)
    print(result_json)
    proposal = analyze(result_json)
    review(payload["result_id"], proposal)


if __name__ == "__main__":
    main()
