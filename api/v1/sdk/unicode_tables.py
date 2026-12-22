"""Generate Unicode 15.0 case tables from the official UCD text files."""
from pathlib import Path
import sys

root = Path(sys.argv[1])
upper, lower, transparent = {}, {}, []
for line in (root / "UnicodeData.txt").read_text().splitlines():
    fields = line.split(";")
    source = int(fields[0], 16)
    if int(fields[3]) not in (0, 230):
        transparent.append(source)
    for table, index in [(upper, 12), (lower, 13)]:
        if fields[index]:
            table[source] = [int(fields[index], 16)]
for line in (root / "SpecialCasing.txt").read_text().splitlines():
    fields = [field.strip() for field in line.split("#")[0].split(";")]
    if len(fields) >= 5 and not fields[4]:
        source = int(fields[0], 16)
        lower[source] = [int(x, 16) for x in fields[1].split()]
        upper[source] = [int(x, 16) for x in fields[3].split()]

print("/* Unicode 15.0.0 UCD. See UNICODE-LICENSE.txt. */")
for name, table in [("upper", upper), ("lower", lower)]:
    print(f"static const struct case_map {name}_map[] = {{")
    for source, codes in sorted(table.items()):
        if codes != [source]:
            padded = codes + [0] * (3 - len(codes))
            print(f"    {{0x{source:X}, {{{', '.join(f'0x{x:X}' for x in padded)}}}}},")
    print("};")

for name in ["Cased", "Case_Ignorable"]:
    print(f"static const struct code_range {name.lower()}_ranges[] = {{")
    for line in (root / "DerivedCoreProperties.txt").read_text().splitlines():
        fields = [field.strip() for field in line.split("#")[0].split(";")]
        if len(fields) == 2 and fields[1] == name:
            ends = fields[0].split("..")
            print(f"    {{0x{ends[0]}, 0x{ends[-1]}}},")
    print("};")

print("static const struct code_range before_dot_ranges[] = {")
groups = []
for code in transparent:
    if groups and code == groups[-1][1] + 1:
        groups[-1][1] = code
    else:
        groups.append([code, code])
for first, last in groups:
    print(f"    {{0x{first:X}, 0x{last:X}}},")
print("};")
