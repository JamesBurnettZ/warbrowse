/* geodata.h - country outlines and label points from the bundled Natural
 * Earth data (data/world.txt, data/countries.tsv). */
#pragma once

#include <QList>
#include <QString>
#include <QVector>

struct GeoCountry {
    QString code;      /* ISO2, upper case */
    QString name;
    double  lon = 0, lat = 0;   /* label point used as the line endpoint */
};

struct GeoRing {
    QString code;
    QVector<float> pts;   /* lon,lat pairs */
};

/* Loads the bundled data once; safe to call repeatedly. */
bool geo_data_load(QString *error = nullptr);
const GeoCountry *geo_country_lookup(const QString &code);
/* All countries sorted by name. */
const QList<const GeoCountry *> &geo_countries_sorted();
const QList<GeoRing> &geo_rings();

/* Control point of the curved route from (x1,y1) to (x2,y2) in screen
 * coordinates. The curve bows towards the top of the map and stays
 * inside the given bounds; it never wraps around the map's edges. */
void geo_arc_control(double x1, double y1, double x2, double y2, double left, double top, double right,
                     double bottom, double *cx, double *cy);
