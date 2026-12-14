/* make_icon.cpp - renders data/warbrowse.svg into data/warbrowse.ico
 * (16-256 px, PNG-compressed entries) for the Windows executable, its
 * installer and shortcuts. Run after changing the SVG:
 *
 *   cmake --build <build> --target make_icon
 *   <build>/make_icon data/warbrowse.svg data/warbrowse.ico
 */
#include <QBuffer>
#include <QFile>
#include <QGuiApplication>
#include <QImage>
#include <QPainter>
#include <QSvgRenderer>
#include <QtEndian>

#include <cstdio>

int main(int argc, char **argv)
{
    QGuiApplication app(argc, argv);
    if (argc != 3) {
        fprintf(stderr, "usage: make_icon IN.svg OUT.ico\n");
        return 2;
    }
    QSvgRenderer svg(QString::fromLocal8Bit(argv[1]));
    if (!svg.isValid()) {
        fprintf(stderr, "cannot read %s\n", argv[1]);
        return 1;
    }
    const int sizes[] = { 16, 20, 24, 32, 40, 48, 64, 128, 256 };
    QList<QByteArray> pngs;
    for (int s : sizes) {
        QImage img(s, s, QImage::Format_ARGB32_Premultiplied);
        img.fill(Qt::transparent);
        QPainter p(&img);
        p.setRenderHint(QPainter::Antialiasing);
        svg.render(&p);
        p.end();
        QByteArray png;
        QBuffer buf(&png);
        buf.open(QIODevice::WriteOnly);
        img.save(&buf, "PNG");
        pngs << png;
    }

    /* ICONDIR, then one ICONDIRENTRY per image, then the PNG data. */
    QByteArray ico;
    auto u16 = [&ico](quint16 v) { v = qToLittleEndian(v); ico.append(reinterpret_cast<const char *>(&v), 2); };
    auto u32 = [&ico](quint32 v) { v = qToLittleEndian(v); ico.append(reinterpret_cast<const char *>(&v), 4); };
    const int n = int(pngs.size());
    u16(0);
    u16(1);   /* icon */
    u16(quint16(n));
    quint32 offset = 6 + 16 * n;
    for (int i = 0; i < n; i++) {
        const int s = sizes[i];
        ico.append(char(s >= 256 ? 0 : s));   /* 0 means 256 */
        ico.append(char(s >= 256 ? 0 : s));
        ico.append(char(0));   /* no palette */
        ico.append(char(0));
        u16(1);    /* planes */
        u16(32);   /* bits per pixel */
        u32(quint32(pngs[i].size()));
        u32(offset);
        offset += quint32(pngs[i].size());
    }
    for (const QByteArray &png : pngs)
        ico += png;

    QFile out(QString::fromLocal8Bit(argv[2]));
    if (!out.open(QIODevice::WriteOnly) || out.write(ico) != ico.size()) {
        fprintf(stderr, "cannot write %s\n", argv[2]);
        return 1;
    }
    printf("%s: %d sizes, %lld bytes\n", argv[2], n, static_cast<long long>(ico.size()));
    return 0;
}
