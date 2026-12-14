/* report.h - the "Export report" file: an AI prompt for a privacy report
 * (data/report-prompt.txt) followed by every table as CSV, each under a
 * "CSV DATA: <title>" line. */
#pragma once

#include <QDateTime>
#include <QString>
#include <QStringList>

class RowModel;

/* Appends v as a quoted CSV field. Line breaks become spaces so every
 * row stays on one line; values longer than max_len characters (0 = no
 * limit) are cut and end in "…". */
void report_csv_field(QString &s, const QString &v, int max_len = 0);

/* Starts a table: the "CSV DATA: title" line and the header row. */
void report_csv_begin(QString &s, const QString &title, const QStringList &headers);

/* Appends one row of values. */
void report_csv_row(QString &s, const QStringList &values);

/* A whole table from fields of a RowModel, in model order. Long values
 * are cut to max_len. */
void report_csv_model(QString &s, const QString &title, const RowModel *model, const QStringList &headers,
                      const QList<int> &fields, int max_len);

/* Markdown export ("Export Markdown…"). */

/* v as text for one cell of a Markdown table: line breaks become spaces,
 * characters with a Markdown meaning are backslash-escaped, and values
 * longer than max_len characters (0 = no limit) are cut and end in "…". */
QString report_md_cell(const QString &v, int max_len = 0);

/* "## title (N)" and a table of `rows` (cells cut to max_len), or
 * "_None._" when there are none. */
void report_md_rows(QString &s, const QString &title, const QStringList &headers, const QList<QStringList> &rows,
                    int max_len = 0);

/* The same from fields of a RowModel, rows most severe first (the
 * tables' default order). */
void report_md_model(QString &s, const QString &title, const RowModel *model, const QStringList &headers,
                     const QList<int> &fields, int max_len = 0);

/* The AI prompt that heads the Markdown export (data/md-prompt.md): a
 * full privacy report plus a social media post of at most 280
 * characters. Ends with a "---" line; the data follows. */
QString report_md_prompt();

/* The prompt that heads the file (ends with "BEGIN MEASUREMENT DATA"). */
QString report_prompt();

/* Closes the data block. */
void report_end(QString &s);

/* privacy-report-<site>-<YYYYMMDD-HHMM>.txt, with the site name reduced
 * to safe file-name characters. */
QString report_file_name(const QString &site, const QDateTime &when);
