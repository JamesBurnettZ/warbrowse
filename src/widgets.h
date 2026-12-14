/* widgets.h - small pieces shared by the windows: the sorting proxy every
 * table uses, a ready-made table view and the grey hint label. */
#pragma once

#include <QLabel>
#include <QSortFilterProxyModel>
#include <QTreeView>

#include <functional>

class RowModel;

/* Sorts by row severity (most severe first) until the user clicks a
 * column header; from then on by that column, toggling the direction on
 * each click. An optional filter hides rows. */
class SeverityProxy : public QSortFilterProxyModel
{
    Q_OBJECT
public:
    explicit SeverityProxy(QObject *parent = nullptr);
    void setFilter(std::function<bool(int source_row)> f);
    void refilter();
    void sortBySeverity();
    void sortByColumn(int column, Qt::SortOrder order);
    bool bySeverity() const { return m_bySeverity; }

protected:
    bool lessThan(const QModelIndex &a, const QModelIndex &b) const override;
    bool filterAcceptsRow(int row, const QModelIndex &parent) const override;

private:
    bool m_bySeverity = true;
    std::function<bool(int)> m_filter;
};

/* A flat, sortable table on `model` through a SeverityProxy (parented to
 * the view). `widths` are initial column widths in pixels. */
QTreeView *make_table(RowModel *model, const QList<int> &widths, SeverityProxy **proxy_out = nullptr,
                      QWidget *parent = nullptr);

/* Source row of a view index (through the proxy), or -1. */
int table_source_row(QTreeView *view, const QModelIndex &index);

/* Grey, word-wrapped explanatory text. */
QLabel *hint_label(const QString &text, QWidget *parent = nullptr);

/* Red used for trackers throughout the UI. */
#define TRACKER_COLOR "#d32f2f"
#define MAYBE_COLOR   "#e65100"
