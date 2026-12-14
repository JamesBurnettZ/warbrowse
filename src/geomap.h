/* geomap.h - world atlas widget: draws countries from the bundled
 * Natural Earth data and curved lines from the origin country to every
 * country connections go to. */
#pragma once

#include <QHash>
#include <QImage>
#include <QWidget>

class GeoMap : public QWidget
{
    Q_OBJECT
public:
    explicit GeoMap(QWidget *parent = nullptr);

    void setOrigin(const QString &code);
    /* "dark" (inverted atlas), "light", or "system" (follow the palette). */
    void setMapStyle(const QString &style);
    void clear();
    /* Adds or replaces a destination. `confirmed` = a live connection was
     * seen (solid line); otherwise the line is dashed (DNS answer only).
     * `details` is shown in the tooltip. */
    void setDestination(const QString &code, unsigned hosts, unsigned trackers, bool confirmed, const QString &details);
    unsigned destinationCount() const { return unsigned(m_dests.size()); }

    QSize sizeHint() const override { return QSize(640, 360); }
    QSize minimumSizeHint() const override { return QSize(320, 180); }

protected:
    void paintEvent(QPaintEvent *) override;
    bool event(QEvent *e) override;
    void changeEvent(QEvent *e) override;

private:
    struct Dest {
        QString code;
        unsigned hosts = 0, trackers = 0;
        bool confirmed = false;
        QString details;
    };
    bool wantDark() const;
    void updateProjection(int w, int h);
    QPointF project(double lon, double lat) const;
    void buildBase(int w, int h, bool dark, qreal dpr);

    QString m_origin = QStringLiteral("US");
    QString m_style = QStringLiteral("dark");
    QHash<QString, Dest> m_dests;
    QImage m_base;
    bool m_baseDark = false;
    double m_ox = 0, m_oy = 0, m_scale = 1;
};
