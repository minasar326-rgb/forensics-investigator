import os, sys, tempfile, unittest, shutil
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import forensics, make_sample

class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(); make_sample.main(os.path.join(cls.d, "ev"))
        cls.case = forensics.investigate(os.path.join(cls.d, "ev"), year=2026)
        cls.codes = {f["code"] for f in cls.case["findings"]}
    @classmethod
    def tearDownClass(cls): shutil.rmtree(cls.d)
    def test_exif(self):
        m = next(f for f in self.case["files"] if f["path"].endswith("holiday.jpg"))["meta"]
        self.assertEqual(m["Make"], "Canon"); self.assertEqual(m["DateTimeOriginal"], "2026:11:18 16:42:10")
        lat, lon = map(float, m["GPS"].split(","))
        self.assertAlmostEqual(lat, 29.9792, 3); self.assertAlmostEqual(lon, 31.1342, 3)
    def test_hash(self):
        import hashlib
        f = next(f for f in self.case["files"] if f["path"].endswith("notes.txt"))
        self.assertEqual(f["sha256"], hashlib.sha256(b"meeting notes - nothing here\n").hexdigest())
    def test_findings(self):
        for c in ("BRUTE_FORCE", "COMPROMISE", "USER_ADDED", "SUDO_RISKY", "WEB_SQLI", "WEB_TRAVERSAL", "WEB_XSS", "WEB_SCANNER",
                  "EXT_MISMATCH", "DOUBLE_EXT", "EXEC_IN_TMP", "EXIF_GPS"):
            self.assertIn(c, self.codes, c)
    def test_timeline_sorted(self):
        ts = [t["ts"] for t in self.case["timeline"]]; self.assertEqual(ts, sorted(ts))
    def test_readonly_out_guard(self):
        with self.assertRaises(SystemExit): forensics.main([os.path.join(self.d, "ev"), "-o", os.path.join(self.d, "ev", "r")])
    def test_verify(self):
        import csv
        mp = os.path.join(self.d, "h.csv")
        with open(mp, "w", newline="") as f:
            w = csv.writer(f); w.writerow(["path", "sha256"])
            for x in self.case["files"]: w.writerow([x["path"], x["sha256"]])
        open(os.path.join(self.d, "ev", "files", "notes.txt"), "a").write("tampered")
        v = forensics.verify_manifest(forensics.scan_files(os.path.join(self.d, "ev")), mp)
        self.assertEqual(v["modified"], [os.path.join("files", "notes.txt")])
if __name__ == "__main__": unittest.main()
