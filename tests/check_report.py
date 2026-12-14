"""check_report.py REPORT.txt DUMP.json - checks an exported privacy report
against the browser's JSON dump of the same run."""
import csv
import io
import json
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
dump = json.load(open(sys.argv[2]))

def fail(msg):
    print("report check:", msg, file=sys.stderr)
    sys.exit(1)

if "BEGIN MEASUREMENT DATA" not in text or not text.rstrip().endswith("====="):
    fail("missing data markers")
# The prompt mentions both markers; the data sits between the last ones.
prompt, data = text.rsplit("BEGIN MEASUREMENT DATA", 1)
data = data.rsplit("END OF MEASUREMENT DATA", 1)[0]

sections = {}
for block in re.split(r"\nCSV DATA: ", data)[1:]:
    title, body = block.split("\n", 1)
    rows = list(csv.reader(io.StringIO(body.strip("\n=") + "\n")))
    rows = [r for r in rows if r]
    widths = {len(r) for r in rows}
    if len(widths) != 1:
        fail(f"{title}: rows have different column counts {widths}")
    sections[title] = rows

want = ["Measurement Summary", "Domains", "Detected Hosts", "Fingerprinting", "Cookies", "Storage",
        "Identifier Leakage"]
if list(sections) != want:
    fail(f"sections {list(sections)} != {want}")

summary = dict(sections["Measurement Summary"][1:])
# Every count the scoring formula names must be in the summary.
scoring = prompt.split("3. SCORING", 1)[1].split("4. REPORT STRUCTURE", 1)[0]
for key in set(re.findall(r"\b[a-z]+(?:_[a-z]+)+\b", scoring)):
    if key not in summary:
        fail(f"scoring uses {key}, which the summary lacks")
    if not summary[key].isdigit():
        fail(f"{key} is not a count: {summary[key]!r}")

def count(title):
    return len(sections[title]) - 1

checks = [
    (count("Detected Hosts"), len(dump["hosts"]), "hosts"),
    (int(summary["hosts"]), len(dump["hosts"]), "summary hosts"),
    (count("Domains"), int(summary["domains"]), "domains"),
    (count("Fingerprinting"), len(dump["fingerprinting"]), "fingerprinting"),
    (count("Cookies"), len(dump["cookies"]), "cookies"),
    (count("Storage"), len(dump["storage"]), "storage"),
    (count("Identifier Leakage"), len(dump["leaks"]), "leaks"),
]
for got, expected, what in checks:
    if got != expected:
        fail(f"{what}: {got} rows, expected {expected}")
if not summary["site"] or not summary["pages_visited"].startswith("http"):
    fail("summary does not name the site and pages")
if count("Domains") < 1:
    fail("no domains")
print(f"  report: {len(text)} bytes, {count('Domains')} domains, {count('Detected Hosts')} hosts, "
      f"{count('Cookies')} cookies, {count('Identifier Leakage')} leaks")
