"""check_markdown.py EXPORT.md DUMP.json - checks a Markdown export (AI
prompt + tables) against the browser's JSON dump of the same run."""
import json
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
dump = json.load(open(sys.argv[2], encoding="utf-8"))


def fail(msg):
    print("markdown check:", msg, file=sys.stderr)
    sys.exit(1)


if "\n# Measurement data: " not in text or not text.rstrip().endswith("*End of measurement data.*"):
    fail("missing data markers")
prompt, data = text.split("\n# Measurement data: ", 1)
for need in ("## 5. Social media post (at most 280 characters)", "## Social post", "280 characters",
             "# Privacy Report: <site>"):
    if need not in prompt:
        fail(f"prompt lacks {need!r}")

# "## Title (N)" followed by a table with N rows, or "_None._".
sections = {}
for m in re.finditer(r"^## ([^\n]+?) \((\d+)\)\n\n(.*?)(?=\n## |\n---\n|\Z)", data, re.S | re.M):
    title, n, body = m.group(1), int(m.group(2)), m.group(3)
    lines = [l for l in body.splitlines() if l.startswith("|")]
    if n == 0:
        if "_None._" not in body:
            fail(f"{title}: empty table without _None._")
        sections[title] = []
        continue
    if len(lines) != n + 2 or not set(lines[1].replace(" ", "")) <= set("|-"):
        fail(f"{title}: expected header, separator and {n} rows, got {len(lines)} table lines")
    # Unescaped pipes would add columns.
    widths = {len(re.findall(r"(?<!\\)\|", l)) for l in lines}
    if len(widths) != 1:
        fail(f"{title}: rows have different column counts {widths}")
    sections[title] = lines[2:]

want = ["Measurement Summary", "Domains", "Detected Hosts", "Fingerprinting", "Cookies", "Storage",
        "Identifier Leakage"]
if list(sections) != want:
    fail(f"sections {list(sections)} != {want}")


def unescape(cell):
    return re.sub(r"\\(.)", r"\1", cell.strip())


summary = {}
for line in sections["Measurement Summary"]:
    cells = re.split(r"(?<!\\)\|", line)[1:-1]
    summary[unescape(cells[0])] = unescape(cells[1])

# Every count the scoring formulas name must be in the summary.
scoring = prompt.split("## 3. Scoring", 1)[1].split("## 4. ", 1)[0]
for key in set(re.findall(r"\b[a-z]+(?:_[a-z]+)+\b", scoring)):
    if key not in summary:
        fail(f"scoring uses {key}, which the summary lacks")
    if not summary[key].isdigit():
        fail(f"{key} is not a count: {summary[key]!r}")

checks = [
    (len(sections["Detected Hosts"]), len(dump["hosts"]), "hosts"),
    (len(sections["Domains"]), int(summary["domains"]), "domains"),
    (len(sections["Fingerprinting"]), len(dump["fingerprinting"]), "fingerprinting"),
    (len(sections["Cookies"]), len(dump["cookies"]), "cookies"),
    (len(sections["Storage"]), len(dump["storage"]), "storage"),
    (len(sections["Identifier Leakage"]), len(dump["leaks"]), "leaks"),
]
for got, expected, what in checks:
    if got != expected:
        fail(f"{what}: {got} rows, expected {expected}")
print(f"  markdown: {len(text)} bytes, {len(sections['Domains'])} domains, "
      f"{len(sections['Detected Hosts'])} hosts, {len(sections['Cookies'])} cookies")
