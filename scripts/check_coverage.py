"""Check the managed interop baseline reported by Coverlet."""

import argparse
from fractions import Fraction
from pathlib import Path
import xml.etree.ElementTree as ET


def coverage_ratio(summary, covered_attribute, total_attribute):
    covered = int(summary.attrib[covered_attribute])
    total = int(summary.attrib[total_attribute])
    if not 0 <= covered <= total or total == 0:
        raise ValueError(f"invalid coverage counter: {covered}/{total}")
    return covered, total, Fraction(covered, total)


def check(results):
    # Coverlet writes one report in a run directory. The TRX logger copies
    # attachments into a separate, deeper In/<host> directory.
    reports = sorted(results.glob("*/coverage.opencover.xml"))
    if len(reports) != 1:
        raise ValueError(f"expected one OpenCover report, found {len(reports)}")
    root = ET.parse(reports[0]).getroot()
    if root.tag != "CoverageSession":
        raise ValueError("missing OpenCover coverage session")
    modules = [module.text for module in root.findall("./Modules/Module/ModuleName")]
    if modules != ["Pyloros.Managed"]:
        raise ValueError(f"expected only Pyloros.Managed coverage, found {modules}")
    summary = root.find("Summary")
    if summary is None:
        raise ValueError("missing OpenCover summary")

    lines = coverage_ratio(summary, "visitedSequencePoints", "numSequencePoints")
    branches = coverage_ratio(summary, "visitedBranchPoints", "numBranchPoints")
    print(f"Line coverage: {lines[0]}/{lines[1]}")
    print(f"Branch coverage: {branches[0]}/{branches[1]}")
    if lines[2] < Fraction(93, 95) or branches[2] < Fraction(8, 10):
        raise ValueError("coverage below the measured baseline of 93/95 lines and 8/10 branches")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path, help="directory containing OpenCover output")
    args = parser.parse_args()
    try:
        check(args.results)
    except (OSError, KeyError, ValueError, ET.ParseError) as error:
        raise SystemExit(f"Coverage check failed: {error}") from error
