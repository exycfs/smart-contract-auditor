#!/usr/bin/env python3
"""Smart Contract Auditor - AI security analysis."""
import argparse, os
from auditor import ContractAuditor

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--contract", required=True, help="Solidity file")
    p.add_argument("--severity", default="medium")
    args = p.parse_args()
    auditor = ContractAuditor(api_key=os.environ.get("MIMO_API_KEY", ""))
    with open(args.contract) as f: code = f.read()
    findings = auditor.audit(code)
    for f in findings:
        print(f"[{f['severity'].upper()}] {f['category']}: {f['description']} (line {f.get('line', '?')})")
    print(f"\nTotal: {len(findings)} findings")

if __name__ == "__main__":
    main()
