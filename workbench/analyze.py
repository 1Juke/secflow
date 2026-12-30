import os

from anthropic import Anthropic

MODEL = os.getenv("SECFLOW_MODEL", "claude-haiku-5-5")

SYSTEM_PROMPT = (
    "You are a penetration testing assistant. You receive raw output from an "
    "authorized security tool run against the user's own test lab. Write findings "
    "only from the evidence in that output. Quote the exact status codes, header "
    "names and result ids you rely on. Do not invent CVSS vectors; give one only "
    "when every metric follows from the evidence, otherwise use a qualitative "
    "severity and say why. Mark anything ambiguous as needing verification. A "
    "human reviews every finding, so make each claim checkable against the output."
)


def analyze(result_json):
    client = Anthropic()
    message = client.messages.create(
        model=MODEL,
        max_tokens=1500,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": "Tool output:\n\n" + result_json}],
    )
    return "".join(block.text for block in message.content if block.type == "text")
