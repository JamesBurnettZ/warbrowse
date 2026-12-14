/* geodata.cpp - bundled country data */
#include "geodata.h"

#include <QCollator>
#include <QFile>
#include <QHash>

#include <algorithm>
#include <cmath>
#include <cstdlib>

namespace {
struct Data {
    bool loaded = false;
    QList<GeoRing> rings;
    QHash<QString, GeoCountry> countries;
    QList<const GeoCountry *> sorted;
};

Data &data()
{
    static Data d;
    return d;
}

bool read_resource(const char *path, QByteArray *out, QString *error)
{
    QFile f(QString::fromLatin1(path));
    if (!f.open(QIODevice::ReadOnly)) {
        if (error)
            *error = QStringLiteral("%1: %2").arg(QString::fromLatin1(path), f.errorString());
        return false;
    }
    *out = f.readAll();
    return true;
}
} // namespace

bool geo_data_load(QString *error)
{
    Data &d = data();
    if (d.loaded)
        return true;

    QByteArray world, tsv;
    if (!read_resource(":/world.txt", &world, error) || !read_resource(":/countries.tsv", &tsv, error))
        return false;

    /* world.txt: one ring per line, "CC" then "lon,lat lon,lat ...". */
    for (const QByteArray &line : world.split('\n')) {
        if (line.startsWith('#') || line.size() < 4)
            continue;
        GeoRing r;
        r.code = QString::fromLatin1(line.left(2));
        const char *p = line.constData() + 2;
        const char *end_all = line.constData() + line.size();
        while (p < end_all && *p) {
            char *end;
            double lon = strtod(p, &end);
            if (end == p || *end != ',')
                break;
            char *next;
            double lat = strtod(end + 1, &next);
            if (next == end + 1)
                break;
            r.pts << float(lon) << float(lat);
            p = next;
        }
        if (!r.pts.isEmpty())
            d.rings << r;
    }

    for (const QByteArray &raw : tsv.split('\n')) {
        QByteArray l = raw;
        if (l.endsWith('\r'))
            l.chop(1);
        if (l.isEmpty() || l.startsWith('#'))
            continue;
        QList<QByteArray> f = l.split('\t');
        if (f.size() != 4 || f[0].size() != 2)
            continue;
        GeoCountry c;
        c.code = QString::fromLatin1(f[0]);
        c.name = QString::fromUtf8(f[1]);
        c.lon = strtod(f[2].constData(), nullptr);
        c.lat = strtod(f[3].constData(), nullptr);
        d.countries.insert(c.code, c);
    }
    for (auto it = d.countries.constBegin(); it != d.countries.constEnd(); ++it)
        d.sorted << &it.value();
    QCollator coll;
    std::sort(d.sorted.begin(), d.sorted.end(),
              [&](const GeoCountry *a, const GeoCountry *b) { return coll.compare(a->name, b->name) < 0; });

    d.loaded = !d.rings.isEmpty() && !d.countries.isEmpty();
    if (!d.loaded && error)
        *error = QStringLiteral("map data is empty");
    return d.loaded;
}

const GeoCountry *geo_country_lookup(const QString &code)
{
    if (code.size() != 2 || !geo_data_load())
        return nullptr;
    const Data &d = data();
    auto it = d.countries.constFind(code.toUpper());
    return it == d.countries.constEnd() ? nullptr : &it.value();
}

const QList<const GeoCountry *> &geo_countries_sorted()
{
    geo_data_load();
    return data().sorted;
}

const QList<GeoRing> &geo_rings()
{
    geo_data_load();
    return data().rings;
}

void geo_arc_control(double x1, double y1, double x2, double y2, double left, double top, double right,
                     double bottom, double *cx, double *cy)
{
    /* Bow the line sideways by a fifth of its length, towards the top of
     * the map (like a flight map), so parallel routes stay apart. */
    double mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
    double dx = x2 - x1, dy = y2 - y1;
    double len = std::sqrt(dx * dx + dy * dy);
    double nx = 0, ny = 0;
    if (len > 0) {
        nx = -dy / len;
        ny = dx / len;
        if (ny > 0 || (ny == 0 && nx > 0)) {
            nx = -nx;
            ny = -ny;
        }
    }
    /* Clamping the control point inside the map keeps the whole curve
     * inside it: a Bezier curve stays within its control points' hull. */
    *cx = std::clamp(mx + nx * len * 0.2, left, right);
    *cy = std::clamp(my + ny * len * 0.2, top, bottom);
}
