/* widgets.cpp - shared table helpers */
#include "widgets.h"

#include "rowmodel.h"

#include <QHeaderView>

SeverityProxy::SeverityProxy(QObject *parent) : QSortFilterProxyModel(parent)
{
    setDynamicSortFilter(true);
    setSortRole(RowModel::SortRole);
    sortBySeverity();
}

void SeverityProxy::setFilter(std::function<bool(int)> f)
{
    m_filter = std::move(f);
    refilter();
}

void SeverityProxy::refilter()
{
#if QT_VERSION >= QT_VERSION_CHECK(6, 10, 0)
    beginFilterChange();
    endFilterChange(QSortFilterProxyModel::Direction::Rows);
#else
    invalidateFilter();
#endif
}

void SeverityProxy::sortBySeverity()
{
    m_bySeverity = true;
    invalidate();
    sort(0, Qt::DescendingOrder);
}

void SeverityProxy::sortByColumn(int column, Qt::SortOrder order)
{
    m_bySeverity = false;
    invalidate();
    sort(column, order);
}

static int compare_variants(const QVariant &a, const QVariant &b)
{
    const bool na = a.canConvert<double>() && a.typeId() != QMetaType::QString && a.typeId() != QMetaType::Bool;
    const bool nb = b.canConvert<double>() && b.typeId() != QMetaType::QString && b.typeId() != QMetaType::Bool;
    if (na && nb) {
        double x = a.toDouble(), y = b.toDouble();
        return x < y ? -1 : x > y ? 1 : 0;
    }
    return QString::localeAwareCompare(rowmodel_text(a), rowmodel_text(b));
}

bool SeverityProxy::lessThan(const QModelIndex &a, const QModelIndex &b) const
{
    if (m_bySeverity) {
        int c = compare_variants(a.data(RowModel::SeverityRole), b.data(RowModel::SeverityRole));
        if (c != 0)
            return c < 0;
        /* Equal severity: keep insertion order (descending sort reverses it). */
        return a.row() > b.row();
    }
    int c = compare_variants(a.data(RowModel::SortRole), b.data(RowModel::SortRole));
    if (c != 0)
        return c < 0;
    return a.row() < b.row();
}

bool SeverityProxy::filterAcceptsRow(int row, const QModelIndex &) const
{
    return !m_filter || m_filter(row);
}

QTreeView *make_table(RowModel *model, const QList<int> &widths, SeverityProxy **proxy_out, QWidget *parent)
{
    auto *view = new QTreeView(parent);
    auto *proxy = new SeverityProxy(view);
    proxy->setSourceModel(model);
    view->setModel(proxy);
    view->setRootIsDecorated(false);
    view->setUniformRowHeights(true);
    view->setAlternatingRowColors(true);
    view->setSelectionMode(QAbstractItemView::SingleSelection);
    view->setSelectionBehavior(QAbstractItemView::SelectRows);
    view->setTextElideMode(Qt::ElideRight);
    view->setAllColumnsShowFocus(true);
    view->setEditTriggers(QAbstractItemView::NoEditTriggers);

    QHeaderView *h = view->header();
    h->setSectionsClickable(true);
    h->setSortIndicatorShown(false);
    h->setStretchLastSection(true);
    h->setSectionsMovable(false);
    for (int i = 0; i < widths.size() && i < model->columnCount(); i++)
        view->setColumnWidth(i, widths[i]);

    QObject::connect(h, &QHeaderView::sectionClicked, view, [view, proxy, h](int section) {
        Qt::SortOrder order = Qt::AscendingOrder;
        if (!proxy->bySeverity() && h->sortIndicatorSection() == section && h->sortIndicatorOrder() == Qt::AscendingOrder)
            order = Qt::DescendingOrder;
        h->setSortIndicatorShown(true);
        h->setSortIndicator(section, order);
        proxy->sortByColumn(section, order);
        Q_UNUSED(view);
    });
    if (proxy_out)
        *proxy_out = proxy;
    return view;
}

int table_source_row(QTreeView *view, const QModelIndex &index)
{
    auto *proxy = qobject_cast<QSortFilterProxyModel *>(view->model());
    if (!index.isValid())
        return -1;
    return proxy ? proxy->mapToSource(index).row() : index.row();
}

QLabel *hint_label(const QString &text, QWidget *parent)
{
    auto *l = new QLabel(text, parent);
    l->setWordWrap(true);
    l->setTextFormat(Qt::PlainText);
    QPalette pal = l->palette();
    pal.setColor(QPalette::WindowText, pal.color(QPalette::Disabled, QPalette::WindowText));
    l->setPalette(pal);
    return l;
}
