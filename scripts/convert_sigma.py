"""Validate the Sigma rules and convert them to Splunk SPL and Microsoft Defender XDR KQL.

Usage: python scripts/convert_sigma.py
Requires: pip install pysigma-backend-kusto pysigma-backend-splunk
Output: detections/sigma/converted/{spl,kql}/
"""
import glob
import pathlib
import sys

from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline


def main() -> int:
    files = sorted(glob.glob("detections/sigma/*.yml"))
    if not files:
        print("No Sigma rules found", file=sys.stderr)
        return 1
    out = pathlib.Path("detections/sigma/converted")
    backends = {
        "kql": KustoBackend(processing_pipeline=microsoft_xdr_pipeline()),
        "spl": SplunkBackend(),
    }
    for path in files:
        for name, backend in backends.items():
            # Load a fresh copy per backend: pipelines change field names in place.
            collection = SigmaCollection.load_ruleset([path])
            for rule in collection.rules:
                if rule.errors:
                    print(f"{path}: {rule.errors}", file=sys.stderr)
                    return 1
            target = out / name / (pathlib.Path(path).stem + "." + name)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("\n".join(backend.convert(collection)) + "\n", encoding="utf-8")
        print(f"OK  {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
