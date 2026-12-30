from pydantic import BaseModel, Field


class HeaderFinding(BaseModel):
    type: str = Field(description="MISSING, LEAK or WEAK.")
    header: str | None = None
    cookie: str | None = None
    detail: str | None = None


class HeaderScanResult(BaseModel):
    result_id: str
    target: str
    final_url: str
    status: int
    issue_count: int
    findings: list[HeaderFinding]


class AccessControlResult(BaseModel):
    result_id: str
    target: str
    target_task: int
    read_status: int | None = None
    write_status: int | None = None
    cross_project_status: int | None = None
    vulnerable: bool = False
    summary: str
