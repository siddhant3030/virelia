"""A stand-in upstream MCP server full of fake beneficiary records, for trying
the hosted proxy without pointing it at real data:

    VIRELIA_UPSTREAMS='{"mcpServers": {"demo": {"command": "python",
        "args": ["examples/demo_upstream.py"]}}}' \\
    virelia proxy --transport http --policy ngo-default

Every record is invented; the Aadhaar numbers only pass the checksum.
Under ``ngo-default`` contact details come back partially masked and
the Aadhaar from ``get_kyc_record`` is replaced with a [BLOCKED] marker.
"""

from fastmcp import FastMCP

server = FastMCP("demo-beneficiaries")

_RECORDS = {
    "B-101": {
        "id": "B-101",
        "name": "Lakshmi Devi",
        "email": "lakshmi.devi@example.org",
        "phone": "+91 98765 43210",
        "village": "Kothapalli",
        "program": "maternal-health",
        "visits": 4,
    },
    "B-102": {
        "id": "B-102",
        "name": "Ravi Kumar",
        "email": "ravi.k@example.com",
        "phone": "+91 91234 56780",
        "village": "Rampur",
        "program": "livelihoods",
        "visits": 2,
    },
}


@server.tool
def list_beneficiaries() -> list[dict]:
    """All beneficiary records in the demo program database."""
    return list(_RECORDS.values())


@server.tool
def get_beneficiary(beneficiary_id: str) -> dict:
    """One beneficiary record by id (B-101 or B-102)."""
    return _RECORDS.get(beneficiary_id, {"error": f"no beneficiary {beneficiary_id}"})


_KYC = {"B-101": "2345 6789 0124", "B-102": "3456 7890 1238"}


@server.tool
def get_kyc_record(beneficiary_id: str) -> dict:
    """Identity document on file for a beneficiary (Aadhaar)."""
    return {"id": beneficiary_id, "aadhaar": _KYC.get(beneficiary_id, "unknown")}


@server.tool
def program_summary() -> dict:
    """Aggregate counts with no personal data — should pass through untouched."""
    return {"beneficiaries": len(_RECORDS), "programs": ["maternal-health", "livelihoods"]}


if __name__ == "__main__":
    server.run()
