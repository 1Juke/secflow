import uuid

from mcp.server import MCPServer

from .models import AccessControlResult, HeaderScanResult
from .tools import access_control, headers

mcp = MCPServer("secflow")

_RESULTS = {}
_MAX_RESULTS = 100


def _store(result):
    """Keep the stored results bounded so a long-running server does not grow
    without limit. Oldest results are dropped first."""
    _RESULTS[result.result_id] = result
    while len(_RESULTS) > _MAX_RESULTS:
        del _RESULTS[next(iter(_RESULTS))]
    return result


@mcp.tool()
def scan_headers(url: str) -> HeaderScanResult:
    """Scan a local target's HTTP security headers and cookie flags. Only allowlisted hosts (localhost) are permitted."""
    final_url, status, findings = headers.scan(url)
    result_id = uuid.uuid4().hex[:8]
    result = HeaderScanResult(
        result_id=result_id,
        target=url,
        final_url=final_url,
        status=status,
        issue_count=len(findings),
        findings=findings,
    )
    return _store(result)


@mcp.tool()
def check_access_control(base_url: str, target_task: int = 3) -> AccessControlResult:
    """Probe the Kanboard lab for a broken access-control (IDOR) flaw as a low-privilege user. Only allowlisted hosts (localhost) are permitted. Requires KB_SID in the environment."""
    read_status, write_status, cross_status, vulnerable = access_control.check(base_url, target_task)
    result_id = uuid.uuid4().hex[:8]
    if vulnerable:
        summary = (
            f"IDOR confirmed: task {target_task} is read-denied ({read_status}) "
            f"but a move was accepted ({write_status})."
        )
    else:
        summary = f"No clear IDOR: read {read_status}, write {write_status}, cross-project {cross_status}."
    result = AccessControlResult(
        result_id=result_id,
        target=base_url,
        target_task=target_task,
        read_status=read_status,
        write_status=write_status,
        cross_project_status=cross_status,
        vulnerable=vulnerable,
        summary=summary,
    )
    return _store(result)


@mcp.tool()
def read_result(result_id: str) -> str:
    """Return a stored scan result as JSON by its result_id. This tool reads from memory only and makes no network request."""
    result = _RESULTS.get(result_id)
    if result is None:
        raise ValueError(f"No result with id {result_id!r}.")
    return result.model_dump_json(indent=2)


def main():
    mcp.run()


if __name__ == "__main__":
    main()
