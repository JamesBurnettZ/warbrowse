/* geomap.cpp - world atlas widget */
#include "geomap.h"

#include "geodata.h"

#include <QHelpEvent>
#include <QPainter>
#include <QPainterPath>
#include <QToolTip>

#include <algorithm>
#include <cmath>

/* Equirectangular projection, cropped to the inhabited latitudes. */
#define LAT_TOP     84.0
#define LAT_BOTTOM -58.0

namespace {
struct Palette {
    QColor ocean, land, border, active, tracker, line, line_tracker, origin, text, panel;
};

QColor rgb(double r, double g, double b)
{
    return QColor::fromRgbF(float(r), float(g), float(b));
}

Palette palette_for(bool dark)
{
    if (dark)
        return { rgb(.10, .13, .18), rgb(.23, .26, .30), rgb(.33, .36, .41), rgb(.17, .35, .52), rgb(.55, .20, .22),
                 rgb(.33, .67, 1.0), rgb(1.0, .38, .35), rgb(.98, .80, .25), rgb(.92, .93, .95), rgb(.08, .09, .12) };
    return { rgb(.84, .90, .95), rgb(.96, .95, .92), rgb(.70, .70, .68), rgb(.70, .83, .95), rgb(.96, .74, .72),
             rgb(.12, .45, .80), rgb(.82, .14, .14), rgb(.95, .62, .05), rgb(.12, .12, .14), rgb(1.0, 1.0, 1.0) };
}

QColor alpha(QColor c, double a)
{
    c.setAlphaF(float(a));
    return c;
}

/* Inverts each pixel's lightness but keeps its hue ("smart invert"):
 * c' = c + 1 - (max + min). Light blue sea becomes navy, pale land
 * becomes near-black, instead of the brown a plain RGB inversion gives. */
void invert_lightness(QImage &img)
{
    for (int y = 0; y < img.height(); y++) {
        QRgb *row = reinterpret_cast<QRgb *>(img.scanLine(y));
        for (int x = 0; x < img.width(); x++) {
            QRgb px = row[x];
            int r = qRed(px), g = qGreen(px), b = qBlue(px);
            int shift = 255 - (std::max({ r, g, b }) + std::min({ r, g, b }));
            r = std::clamp(r + shift, 0, 255);
            g = std::clamp(g + shift, 0, 255);
            b = std::clamp(b + shift, 0, 255);
            row[x] = qRgba(r, g, b, qAlpha(px));
        }
    }
}
} // namespace

GeoMap::GeoMap(QWidget *parent) : QWidget(parent)
{
    QString error;
    if (!geo_data_load(&error))
        qCritical("Could not load map data: %s", qPrintable(error));
    setMouseTracking(true);
}

void GeoMap::setOrigin(const QString &code)
{
    if (code.size() != 2)
        return;
    m_origin = code.toUpper();
    update();
}

void GeoMap::setMapStyle(const QString &style)
{
    m_style = style.isEmpty() ? QStringLiteral("dark") : style;
    update();
}

void GeoMap::clear()
{
    m_dests.clear();
    update();
}

void GeoMap::setDestination(const QString &code, unsigned hosts, unsigned trackers, bool confirmed,
                            const QString &details)
{
    if (code.size() != 2)
        return;
    Dest d;
    d.code = code.toUpper();
    d.hosts = hosts;
    d.trackers = trackers;
    d.confirmed = confirmed;
    d.details = details;
    m_dests.insert(d.code, d);
    update();
}

bool GeoMap::wantDark() const
{
    if (m_style == QLatin1String("light"))
        return false;
    if (m_style != QLatin1String("system"))
        return true;
    return palette().color(QPalette::WindowText).lightnessF() > 0.5;   /* light text = dark theme */
}

void GeoMap::updateProjection(int w, int h)
{
    const double span_lon = 360.0, span_lat = LAT_TOP - LAT_BOTTOM;
    m_scale = std::min(w / span_lon, h / span_lat);
    m_ox = (w - span_lon * m_scale) / 2;
    m_oy = (h - span_lat * m_scale) / 2;
}

QPointF GeoMap::project(double lon, double lat) const
{
    return QPointF(m_ox + (lon + 180.0) * m_scale, m_oy + (LAT_TOP - lat) * m_scale);
}

static QPainterPath ring_path(const GeoMap *, const GeoRing &r, const std::function<QPointF(double, double)> &proj)
{
    QPainterPath path;
    const int n = int(r.pts.size() / 2);
    for (int i = 0; i < n; i++) {
        QPointF p = proj(r.pts[i * 2], r.pts[i * 2 + 1]);
        if (i == 0)
            path.moveTo(p);
        else
            path.lineTo(p);
    }
    path.closeSubpath();
    return path;
}

void GeoMap::buildBase(int w, int h, bool dark, qreal dpr)
{
    m_base = QImage(int(w * dpr), int(h * dpr), QImage::Format_RGB32);
    m_base.setDevicePixelRatio(dpr);
    m_baseDark = dark;

    /* The dark map is the light atlas with its colours inverted. */
    const Palette p = palette_for(false);
    QPainter cr(&m_base);
    cr.setRenderHint(QPainter::Antialiasing);
    cr.fillRect(QRectF(0, 0, w, h), p.ocean);

    /* Graticule every 30 degrees. */
    cr.setPen(QPen(alpha(p.border, 0.35), 0.5));
    for (int lon = -180; lon <= 180; lon += 30)
        cr.drawLine(project(lon, LAT_TOP), project(lon, LAT_BOTTOM));
    for (int lat = -30; lat <= 60; lat += 30)
        cr.drawLine(project(-180, lat), project(180, lat));

    auto proj = [this](double lon, double lat) { return project(lon, lat); };
    QPainterPath land;
    for (const GeoRing &r : geo_rings())
        land.addPath(ring_path(this, r, proj));
    land.setFillRule(Qt::WindingFill);
    cr.fillPath(land, p.land);
    cr.strokePath(land, QPen(p.border, 0.5));
    cr.end();
    if (dark)
        invert_lightness(m_base);
}

void GeoMap::paintEvent(QPaintEvent *)
{
    const int width = this->width(), height = this->height();
    const bool dark = wantDark();
    const Palette p = palette_for(dark);
    updateProjection(width, height);
    const qreal dpr = devicePixelRatioF();

    if (m_base.isNull() || m_base.deviceIndependentSize() != QSizeF(width, height) || m_baseDark != dark ||
        m_base.devicePixelRatio() != dpr)
        buildBase(width, height, dark, dpr);

    QPainter cr(this);
    cr.drawImage(0, 0, m_base);
    cr.setRenderHint(QPainter::Antialiasing);
    auto proj = [this](double lon, double lat) { return project(lon, lat); };

    /* Highlight destination countries. */
    for (const GeoRing &r : geo_rings()) {
        auto it = m_dests.constFind(r.code);
        if (it == m_dests.constEnd())
            continue;
        cr.fillPath(ring_path(this, r, proj), it->trackers ? p.tracker : p.active);
    }

    const GeoCountry *origin = geo_country_lookup(m_origin);
    unsigned max_hosts = 1;
    for (const Dest &d : m_dests)
        max_hosts = std::max(max_hosts, d.hosts);

    const QPointF topleft = project(-180, LAT_TOP), bottomright = project(180, LAT_BOTTOM);

    /* Lines: non-tracker first so tracker lines are drawn on top. */
    for (int pass = 0; pass < 2 && origin; pass++) {
        for (const Dest &d : m_dests) {
            if ((d.trackers > 0) != bool(pass))
                continue;
            const GeoCountry *c = geo_country_lookup(d.code);
            if (!c)
                continue;
            double width_px = 1.2 + 3.0 * std::log1p(double(d.hosts)) / std::log1p(double(max_hosts));
            QColor color = alpha(d.trackers ? p.line_tracker : p.line, 0.85);
            QPen pen(color, width_px, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
            if (!d.confirmed)
                pen.setDashPattern({ 5 / width_px, 4 / width_px });
            cr.setPen(pen);
            cr.setBrush(Qt::NoBrush);
            QPointF b = project(c->lon, c->lat);
            if (c == origin) {
                /* Domestic traffic: a ring around the origin. */
                cr.drawEllipse(b, 9, 9);
            } else {
                /* Drawn across the map, never wrapping around the edges,
                 * even when the shortest flight path would cross the Pacific. */
                QPointF a = project(origin->lon, origin->lat);
                double cx, cy;
                geo_arc_control(a.x(), a.y(), b.x(), b.y(), topleft.x(), topleft.y(), bottomright.x(),
                                bottomright.y(), &cx, &cy);
                QPainterPath path(a);
                path.quadTo(QPointF(cx, cy), b);
                cr.drawPath(path);
                cr.setPen(Qt::NoPen);
                cr.setBrush(color);
                cr.drawEllipse(b, 3, 3);
            }
        }
    }

    /* Destination labels: country name and trackers/hosts. Busiest first,
     * each nudged to a free spot so neighbouring countries stay readable. */
    QFont font = this->font();
    font.setPixelSize(10);
    font.setBold(true);
    cr.setFont(font);
    QFontMetricsF fm(font);
    QList<const Dest *> order;
    for (const Dest &d : m_dests)
        order << &d;
    std::stable_sort(order.begin(), order.end(), [](const Dest *x, const Dest *y) { return x->hosts > y->hosts; });
    QList<QRectF> placed;
    for (const Dest *d : order) {
        const GeoCountry *c = geo_country_lookup(d->code);
        if (!c)
            continue;
        QPointF pt = project(c->lon, c->lat);
        const double x = pt.x(), y = pt.y();
        QString label = QStringLiteral("%1 %2/%3").arg(c->name).arg(d->trackers).arg(d->hosts);
        double bw = fm.horizontalAdvance(label) + 4, bh = 14;
        /* Candidate offsets: right-above, right-below, left-above, left-below, further out. */
        const double offs[][2] = { { 6, -6 }, { 6, 14 }, { -6 - bw, -6 }, { -6 - bw, 14 },
                                   { 6, -20 }, { 6, 28 }, { -6 - bw, -20 }, { -6 - bw, 28 } };
        QRectF r;
        bool ok = false;
        for (const auto &o : offs) {
            r = QRectF(std::clamp(x + o[0] - 2, 0.0, std::max(0.0, width - bw)),
                       std::clamp(y + o[1] - 11, 0.0, std::max(0.0, height - bh)), bw, bh);
            ok = true;
            for (const QRectF &q : placed)
                if (r.intersects(q)) {
                    ok = false;
                    break;
                }
            if (ok)
                break;
        }
        if (!ok)
            r = QRectF(std::clamp(x + 4, 0.0, std::max(0.0, width - bw)), std::clamp(y - 17, 0.0, std::max(0.0, height - bh)),
                       bw, bh);
        placed << r;
        cr.fillRect(r, alpha(p.panel, 0.82));
        cr.setPen(d->trackers ? p.line_tracker : p.text);
        cr.drawText(QPointF(r.x() + 2, r.y() + 11), label);
    }

    if (origin) {
        QPointF o = project(origin->lon, origin->lat);
        cr.setPen(Qt::NoPen);
        cr.setBrush(p.panel);
        cr.drawEllipse(o, 6.5, 6.5);
        cr.setBrush(p.origin);
        cr.drawEllipse(o, 5, 5);
    }

    /* Legend. */
    static const char *const labels[] = { "Origin", "Connection", "Tracker", "DNS answer only", "Label: trackers/hosts" };
    font.setBold(false);
    font.setPixelSize(11);
    cr.setFont(font);
    const double lx = 10, ly = height - 10 - 5 * 16 - 8;
    cr.fillRect(QRectF(lx - 4, ly - 4, 160, 5 * 16 + 12), alpha(p.panel, 0.85));
    for (int i = 0; i < 5; i++) {
        double cy = ly + 8 + i * 16;
        if (i == 0) {
            cr.setPen(Qt::NoPen);
            cr.setBrush(p.origin);
            cr.drawEllipse(QPointF(lx + 10, cy), 4.5, 4.5);
        } else if (i == 4) {
            cr.setPen(p.line_tracker);
            cr.drawText(QPointF(lx, cy + 4), QStringLiteral("2/5"));
        } else {
            QPen pen(i == 2 ? p.line_tracker : p.line, 2);
            if (i == 3)
                pen.setDashPattern({ 2, 1.5 });
            cr.setPen(pen);
            cr.drawLine(QPointF(lx + 2, cy), QPointF(lx + 18, cy));
        }
        cr.setPen(p.text);
        cr.drawText(QPointF(lx + 26, cy + 4), QString::fromLatin1(labels[i]));
    }
}

bool GeoMap::event(QEvent *e)
{
    if (e->type() != QEvent::ToolTip)
        return QWidget::event(e);
    auto *he = static_cast<QHelpEvent *>(e);
    const double x = he->pos().x(), y = he->pos().y();
    const Dest *best = nullptr;
    double best_d = 14 * 14;
    for (const Dest &d : m_dests) {
        const GeoCountry *c = geo_country_lookup(d.code);
        if (!c)
            continue;
        QPointF pt = project(c->lon, c->lat);
        double dd = (pt.x() - x) * (pt.x() - x) + (pt.y() - y) * (pt.y() - y);
        if (dd < best_d) {
            best_d = dd;
            best = &d;
        }
    }
    QString text;
    if (best) {
        const GeoCountry *c = geo_country_lookup(best->code);
        text = QStringLiteral("%1 (%2)\n%3 host%4, %5 tracker%6")
                   .arg(c->name, c->code)
                   .arg(best->hosts)
                   .arg(best->hosts == 1 ? "" : "s")
                   .arg(best->trackers)
                   .arg(best->trackers == 1 ? "" : "s");
        if (!best->details.isEmpty())
            text += QStringLiteral("\n\n") + best->details;
    } else if (const GeoCountry *o = geo_country_lookup(m_origin)) {
        QPointF pt = project(o->lon, o->lat);
        if ((pt.x() - x) * (pt.x() - x) + (pt.y() - y) * (pt.y() - y) < 100)
            text = QStringLiteral("Origin: %1 (%2)").arg(o->name, o->code);
    }
    if (text.isEmpty()) {
        QToolTip::hideText();
        e->ignore();
    } else {
        QToolTip::showText(he->globalPos(), text, this);
    }
    return true;
}

void GeoMap::changeEvent(QEvent *e)
{
    if (e->type() == QEvent::PaletteChange || e->type() == QEvent::StyleChange) {
        m_base = QImage();
        update();
    }
    QWidget::changeEvent(e);
}
