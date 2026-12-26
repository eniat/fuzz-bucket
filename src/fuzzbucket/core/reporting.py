from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


# Creating a dataclass for all vulnerabilities output
@dataclass
class Finding:
    type: str
    url: str
    method: str
    param: str | None = None
    payload: str | None = None
    indicator: str = ""
    status_code: int | None = None
    count: int | None = None
    payload_samples: list[str] = field(default_factory=list)
    response_snippet: str | None = None
    confidence: str | None = None
    evidence: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        dic = asdict(self)
        if dic.get("response_snippet"):
            dic["response_snippet"] = str(dic["response_snippet"])[:200]
        return dic

def crawler_print(endpoints, forms, output_to_file=False, filename="crawler-output.txt"):
    """
        Prints crawler results to console and file
    """
    from ..runtime.console import plain
    print("\n[+] Starting Crawler...")

    # Check that at least one endpoint is discovered
    if endpoints:
        print(f"{len(endpoints)} endpoints discovered.")
    else:
        print("No endpoints discovered.")

    # Check that at least one form is discovered
    if forms:
        print(f"{len(forms)} forms discovered.")
    else:
        print("No forms discovered.")

    # Print
    print("\nEndpoints:")
    for ep in endpoints:
        print(plain(f"  {ep['method']} {ep['url']} (params: {ep['params']})"))

    print("\nForms:")
    for fm in forms:
        print(plain(f"  {fm['method']} {fm['url']} (fields: {fm['form_fields']})"))

    # File output
    if output_to_file:
        p = Path(filename)
        if p.parent and not p.parent.exists():
            p.parent.mkdir(parents=True, exist_ok=True)

        with open(p, "w", encoding="utf-8", errors="replace") as f:
            f.write(f"{len(endpoints)} endpoints discovered.\n")
            f.write(f"{len(forms)} forms discovered.\n\n")

            f.write("Endpoints:\n")
            for ep in endpoints:
                f.write(f"  {ep['method']} {ep['url']} (params: {ep['params']})\n")

            f.write("\nForms:\n")
            for fm in forms:
                f.write(f"  {fm['method']} {fm['url']} (fields: {fm['form_fields']})\n")
