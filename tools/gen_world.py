#!/usr/bin/env python3
"""Regenerate data/world.txt and data/countries.tsv from Natural Earth.

Usage: python3 tools/gen_world.py ne_50m_admin_0_countries.geojson data/

Source: https://github.com/nvkelso/natural-earth-vector (public domain).
Only needed when updating the bundled map; build.sh does not run this.
"""
import json
import sys

# Small territories that ipinfo can return but Natural Earth 50m omits.
EXTRA = {
    "GI": ("Gibraltar", -5.35, 36.14),
    "BQ": ("Caribbean Netherlands", -68.26, 12.18),
    "GP": ("Guadeloupe", -61.55, 16.25),
    "MQ": ("Martinique", -61.02, 14.64),
    "GF": ("French Guiana", -53.13, 3.93),
    "RE": ("Réunion", 55.53, -21.12),
    "YT": ("Mayotte", 45.17, -12.83),
    "TK": ("Tokelau", -171.85, -9.20),
    "SJ": ("Svalbard and Jan Mayen", 16.0, 78.0),
    "CX": ("Christmas Island", 105.69, -10.45),
    "CC": ("Cocos (Keeling) Islands", 96.87, -12.16),
    "BV": ("Bouvet Island", 3.41, -54.42),
    "UM": ("U.S. Minor Outlying Islands", -169.5, 16.73),
    "EU": ("European Union", 10.0, 50.0),
}


def main():
    src, out = sys.argv[1], sys.argv[2].rstrip("/")
    feats = json.load(open(src, encoding="utf-8"))["features"]
    countries = {}
    with open(out + "/world.txt", "w") as w:
        w.write("# Natural Earth 1:50m admin-0 countries (public domain)\n")
        w.write("# one polygon ring per line: ISO2 lon,lat lon,lat ...\n")
        for f in feats:
            p = f["properties"]
            iso = p.get("ISO_A2_EH") or p.get("ISO_A2")
            if not iso or iso == "-99":
                iso = "--"
            else:
                name = "United States" if iso == "US" else p["NAME"]
                countries[iso] = (name, p["LABEL_X"], p["LABEL_Y"])
            g = f["geometry"]
            polys = g["coordinates"] if g["type"] == "MultiPolygon" else [g["coordinates"]]
            for poly in polys:
                ring = poly[0]  # outer ring only; holes are not needed at this scale
                pts, last = [], None
                for lon, lat in ring:
                    pt = "%.2f,%.2f" % (lon, lat)
                    if pt != last:
                        pts.append(pt)
                        last = pt
                if len(pts) >= 3:
                    w.write(iso + " " + " ".join(pts) + "\n")
    for k, v in EXTRA.items():
        countries.setdefault(k, v)
    with open(out + "/countries.tsv", "w", encoding="utf-8") as c:
        c.write("# ISO2\tname\tlon\tlat  (label points, Natural Earth)\n")
        for iso in sorted(countries):
            n, x, y = countries[iso]
            c.write("%s\t%s\t%.3f\t%.3f\n" % (iso, n, x, y))


if __name__ == "__main__":
    main()
