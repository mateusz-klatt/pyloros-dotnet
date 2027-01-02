"""Regression cases for merging Coverlet reports with identical source points."""

import tempfile
import unittest
from pathlib import Path
import xml.etree.ElementTree as ET

from merge_coverage import merge, summaries


def sample(path, uid, hits):
    first, second = hits
    root = ET.fromstring(f"""
      <CoverageSession><Summary/><Modules><Module>
        <ModuleName>Pyloros.Managed</ModuleName>
        <Files><File uid="{uid}" fullPath="{path}"/></Files>
        <Classes><Class><Summary/><FullName>Fixture</FullName><Methods>
          <Method><Summary/><Name>Fixture::Run()</Name><FileRef uid="{uid}"/>
          <SequencePoints>
            <SequencePoint fileid="{uid}" sl="1" sc="1" el="1" ec="2" vc="{first}" />
            <SequencePoint fileid="{uid}" sl="2" sc="1" el="2" ec="2" vc="{second}" />
          </SequencePoints>
          <BranchPoints>
            <BranchPoint fileid="{uid}" sl="1" path="0" offset="7" offsetend="8" vc="{first}" />
            <BranchPoint fileid="{uid}" sl="1" path="1" offset="7" offsetend="12" vc="{second}" />
          </BranchPoints>
          <MethodPoint fileid="{uid}" sl="1" sc="0" el="2" ec="1" vc="{first + second}"/>
          </Method>
        </Methods></Class></Classes></Module></Modules></CoverageSession>
    """)
    summaries(root)
    return root


class MergeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name).resolve()
        self.source = self.repo / "src/Pyloros/Abi.cs"
        self.source.parent.mkdir(parents=True)
        self.source.touch()
        self.linux = self.repo / "linux.xml"
        self.macos = self.repo / "macos.xml"
        self.windows = self.repo / "windows.xml"
        self.output = self.repo / "merged/coverage.opencover.xml"
        ET.ElementTree(sample("/work/src/Pyloros/Abi.cs", 1, (4, 0))).write(self.linux)
        self.mac = sample("/Users/runner/work/src/Pyloros/Abi.cs", 3, (1, 0))
        self.win = sample(r"D:\a\repo\src\Pyloros\Abi.cs", 7, (2, 6))

    def run_merge(self):
        ET.ElementTree(self.mac).write(self.macos)
        ET.ElementTree(self.win).write(self.windows)
        merge(self.linux, self.macos, self.windows, self.output, self.repo)

    def test_merge_points_by_location(self):
        for group in ("SequencePoints", "BranchPoints"):
            node = self.win.find(".//" + group)
            node[:] = reversed(node)
        self.run_merge()
        root = ET.parse(self.output)
        self.assertEqual(root.find(".//File").get("fullPath"), str(self.source))
        self.assertEqual(root.find(".//MethodPoint").get("vc"), "13")
        self.assertEqual(root.find(".//SequencePoint").get("bev"), "2")
        for kind in ("BranchPoint", "SequencePoint"):
            self.assertEqual([p.get("vc") for p in root.iter(kind)], ["7", "6"])
            for summary in root.iter("Summary"):
                self.assertEqual(summary.get("visited" + kind + "s"), "2")
                self.assertEqual(summary.get("num" + kind + "s"), "2")

    def rejected(self):
        with self.assertRaises((ValueError, KeyError, OSError, ET.ParseError)):
            self.run_merge()
        self.assertFalse(self.output.exists())

    def test_reject_unsafe_paths(self):
        for path in ("src/Pyloros/Abi.cs", "C:/outside/Abi.cs", "D:/src/Pyloros/../Abi.cs",
                     "//host/src/Pyloros/Abi.cs", "C:/src/Pyloros/D:/Abi.cs", "D:/src/Pyloros/no.cs"):
            with self.subTest(path=path):
                self.win.find(".//File").set("fullPath", path)
                self.rejected()

    def test_reject_symlink(self):
        self.source.unlink()
        self.source.symlink_to(self.linux)
        self.rejected()

    def test_reject_changed_point_on_macos(self):
        self.mac.find(".//SequencePoint").set("el", "3")
        self.rejected()

    def test_reject_changed_branch_or_method(self):
        self.win.find(".//BranchPoint").set("offset", "90")
        self.rejected()
        self.win.find(".//BranchPoint").set("offset", "7")
        self.win.find(".//Name").text = "Fixture::Other()"
        self.rejected()

    def test_reject_invalid_report(self):
        for xpath, key, value in ((".//SequencePoint", "vc", "-1"), (".//FileRef", "uid", "98"),
                                  (".//BranchPoint", "path", "bad"), ("Summary", "numBranchPoints", "1")):
            with self.subTest(xpath=xpath):
                node = self.win.find(xpath)
                old = node.get(key)
                node.set(key, value)
                self.rejected()
                node.set(key, old)

    def test_reject_duplicate_points(self):
        branches = self.win.find(".//BranchPoints")
        branches[1].attrib.update(branches[0].attrib)
        self.rejected()

    def test_reject_foreign_module(self):
        self.win.find(".//ModuleName").text = "Other"
        self.rejected()

    def test_reject_missing_or_malformed_input(self):
        self.linux.unlink()
        self.rejected()
        self.linux.write_text("<broken")
        self.rejected()


if __name__ == "__main__":
    unittest.main()
