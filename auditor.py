"""Smart contract security analysis engine."""
import re

class ContractAuditor:
    PATTERNS = {
        "reentrancy": {"pattern": r"\.call\{value:|\.call\.value\(", "severity": "critical", "desc": "Potential reentrancy - external call before state update"},
        "unchecked_return": {"pattern": r"\.call\(|\.send\(|\.transfer\(", "severity": "high", "desc": "Unchecked return value from external call"},
        "tx_origin": {"pattern": r"tx\.origin", "severity": "high", "desc": "tx.origin used for authentication - use msg.sender instead"},
        "selfdestruct": {"pattern": r"selfdestruct|suicide\(", "severity": "high", "desc": "Selfdestruct available - can destroy contract"},
        "floating_pragma": {"pattern": r"pragma solidity\s*\^", "severity": "low", "desc": "Floating pragma - lock to specific version"},
        "timestamp_dep": {"pattern": r"block\.timestamp", "severity": "low", "desc": "Block timestamp dependency - can be manipulated by miners"},
        "gas_limit": {"pattern": r"for\s*\(.*\.length", "severity": "medium", "desc": "Loop over array length - potential gas limit issue"},
        "uninitialized": {"pattern": r"address\s+public\s+\w+;", "severity": "medium", "desc": "Potentially uninitialized address variable"},
    }

    def __init__(self, api_key=""): self.client = None
    def audit(self, code: str) -> list:
        findings = []
        lines = code.split("\n")
        for name, rule in self.PATTERNS.items():
            for i, line in enumerate(lines, 1):
                if re.search(rule["pattern"], line):
                    findings.append({"category": name, "severity": rule["severity"], "description": rule["desc"], "line": i, "code": line.strip()})
        return findings
