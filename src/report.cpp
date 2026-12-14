/* report.cpp - building blocks of the exported privacy report file. */
#include "report.h"

#include "rowmodel.h"

#include <QFile>

#include <algorithm>

void report_csv_field(QString &s, const QString &v, int max_len)
{
    s += QLatin1Char('"');
    int chars = 0;
    for (int i = 0; i < v.size(); i++) {
        QChar c = v[i];
        if (max_len && chars++ >= max_len) {
            s += QChar(0x2026);
            break;
        }
        if (c == QLatin1Char('"'))
            s += QStringLiteral("\"\"");
        else if (c == QLatin1Char('\n') || c == QLatin1Char('\r') || c == QLatin1Char('\t'))
            s += QLatin1Char(' ');
        else {
            s += c;
            /* Count a surrogate pair as one character, like UTF-8 code points. */
            if (c.isHighSurrogate() && i + 1 < v.size() && v[i + 1].isLowSurrogate())
                s += v[++i];
        }
    }
    s += QLatin1Char('"');
}

void report_csv_row(QString &s, const QStringList &values)
{
    for (int i = 0; i < values.size(); i++) {
        if (i)
            s += QLatin1Char(',');
        report_csv_field(s, values[i], 0);
    }
    s += QLatin1Char('\n');
}

void report_csv_begin(QString &s, const QString &title, const QStringList &headers)
{
    if (!s.isEmpty() && !s.endsWith(QLatin1Char('\n')))
        s += QLatin1Char('\n');
    s += QStringLiteral("\nCSV DATA: %1\n").arg(title);
    report_csv_row(s, headers);
}

void report_csv_model(QString &s, const QString &title, const RowModel *model, const QStringList &headers,
                      const QList<int> &fields, int max_len)
{
    report_csv_begin(s, title, headers);
    for (int r = 0; r < model->rows(); r++) {
        for (int i = 0; i < fields.size(); i++) {
            if (i)
                s += QLatin1Char(',');
            report_csv_field(s, rowmodel_text(model->get(r, fields[i])), max_len);
        }
        s += QLatin1Char('\n');
    }
}

QString report_md_cell(const QString &v, int max_len)
{
    static const QString special = QStringLiteral("\\|`*_[]<>#~");
    QString s;
    int chars = 0;
    for (int i = 0; i < v.size(); i++) {
        QChar c = v[i];
        if (max_len && chars++ >= max_len) {
            s += QChar(0x2026);
            break;
        }
        if (c == QLatin1Char('\n') || c == QLatin1Char('\r') || c == QLatin1Char('\t')) {
            s += QLatin1Char(' ');
            continue;
        }
        if (special.contains(c))
            s += QLatin1Char('\\');
        s += c;
        if (c.isHighSurrogate() && i + 1 < v.size() && v[i + 1].isLowSurrogate())
            s += v[++i];
    }
    return s.trimmed();
}

void report_md_rows(QString &s, const QString &title, const QStringList &headers, const QList<QStringList> &rows,
                    int max_len)
{
    if (!s.isEmpty() && !s.endsWith(QLatin1String("\n\n")))
        s += s.endsWith(QLatin1Char('\n')) ? QStringLiteral("\n") : QStringLiteral("\n\n");
    s += QStringLiteral("## %1 (%2)\n\n").arg(title).arg(rows.size());
    if (rows.isEmpty()) {
        s += QStringLiteral("_None._\n");
        return;
    }
    s += QLatin1Char('|');
    for (const QString &h : headers)
        s += QLatin1Char(' ') + report_md_cell(h) + QStringLiteral(" |");
    s += QStringLiteral("\n|");
    for (int i = 0; i < headers.size(); i++)
        s += QStringLiteral(" --- |");
    s += QLatin1Char('\n');
    for (const QStringList &row : rows) {
        s += QLatin1Char('|');
        for (int i = 0; i < headers.size(); i++)
            s += QLatin1Char(' ') + report_md_cell(row.value(i), max_len) + QStringLiteral(" |");
        s += QLatin1Char('\n');
    }
}

void report_md_model(QString &s, const QString &title, const RowModel *model, const QStringList &headers,
                     const QList<int> &fields, int max_len)
{
    /* Most severe first, ties in the order the rows appeared. */
    QList<int> order;
    for (int r = 0; r < model->rows(); r++)
        order << r;
    auto severity = [model](int r) { return model->data(model->index(r, 0), RowModel::SeverityRole).toInt(); };
    std::stable_sort(order.begin(), order.end(), [&](int a, int b) { return severity(a) > severity(b); });

    QList<QStringList> rows;
    for (int r : order) {
        QStringList row;
        for (int f : fields)
            row << rowmodel_text(model->get(r, f));
        rows << row;
    }
    report_md_rows(s, title, headers, rows, max_len);
}

QString report_md_prompt()
{
    QFile f(QStringLiteral(":/md-prompt.md"));
    if (!f.open(QIODevice::ReadOnly))
        return QString();
    return QString::fromUtf8(f.readAll());
}

QString report_prompt()
{
    QFile f(QStringLiteral(":/report-prompt.txt"));
    if (!f.open(QIODevice::ReadOnly))
        return QString();
    return QString::fromUtf8(f.readAll());
}

void report_end(QString &s)
{
    s += QStringLiteral("\n=====================================================================\n"
                        "END OF MEASUREMENT DATA\n"
                        "=====================================================================\n");
}

QString report_file_name(const QString &site, const QDateTime &when)
{
    QString name = QStringLiteral("privacy-report-");
    const QByteArray p = (site.isEmpty() ? QStringLiteral("session") : site).toUtf8();
    for (char c : p) {
        bool keep = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-';
        name += keep ? QChar(QLatin1Char(c)).toLower() : QLatin1Char('_');
    }
    name += QStringLiteral("-%1.txt").arg(when.toString(QStringLiteral("yyyyMMdd-HHmm")));
    return name;
}
