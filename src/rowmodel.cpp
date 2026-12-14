/* rowmodel.cpp - generic keyed table model */
#include "rowmodel.h"

#include <QColor>
#include <QFont>

QString rowmodel_text(const QVariant &v)
{
    switch (v.typeId()) {
    case QMetaType::Bool:
        return v.toBool() ? QStringLiteral("Yes") : QString();
    case QMetaType::Double:
        return QString::number(v.toDouble());
    case QMetaType::UnknownType:
        return QString();
    default:
        return v.toString();
    }
}

RowModel::RowModel(int nfields, const QList<Column> &columns, QObject *parent)
    : QAbstractTableModel(parent), m_nfields(nfields), m_columns(columns)
{
}

int RowModel::ensureRow(const QString &key, bool *created)
{
    auto it = m_index.constFind(key);
    if (it != m_index.constEnd()) {
        if (created)
            *created = false;
        return *it;
    }
    int row = int(m_keys.size());
    beginInsertRows(QModelIndex(), row, row);
    m_keys << key;
    m_index.insert(key, row);
    m_rows.append(QVector<QVariant>(m_nfields));
    endInsertRows();
    if (created)
        *created = true;
    return row;
}

QVariant RowModel::get(int row, int field) const
{
    if (row < 0 || row >= m_rows.size() || field < 0 || field >= m_nfields)
        return QVariant();
    return m_rows[row][field];
}

void RowModel::set(int row, int field, const QVariant &value)
{
    setFields(row, { { field, value } });
}

void RowModel::setFields(int row, const QHash<int, QVariant> &values)
{
    if (row < 0 || row >= m_rows.size())
        return;
    bool changed = false;
    for (auto it = values.constBegin(); it != values.constEnd(); ++it) {
        if (it.key() < 0 || it.key() >= m_nfields)
            continue;
        QVariant &slot = m_rows[row][it.key()];
        if (slot != it.value() || slot.typeId() != it.value().typeId()) {
            slot = it.value();
            changed = true;
        }
    }
    if (changed)
        emit dataChanged(index(row, 0), index(row, int(m_columns.size()) - 1));
}

void RowModel::removeKey(const QString &key)
{
    int row = rowForKey(key);
    if (row < 0)
        return;
    beginRemoveRows(QModelIndex(), row, row);
    m_keys.removeAt(row);
    m_rows.removeAt(row);
    m_index.clear();
    for (int i = 0; i < m_keys.size(); i++)
        m_index.insert(m_keys[i], i);
    endRemoveRows();
}

void RowModel::clear()
{
    beginResetModel();
    m_keys.clear();
    m_index.clear();
    m_rows.clear();
    endResetModel();
}

int RowModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : int(m_keys.size());
}

int RowModel::columnCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : int(m_columns.size());
}

QString RowModel::display(int row, int field) const
{
    return rowmodel_text(get(row, field));
}

QVariant RowModel::data(const QModelIndex &idx, int role) const
{
    if (!idx.isValid() || idx.row() >= m_rows.size() || idx.column() >= m_columns.size())
        return QVariant();
    const Column &c = m_columns[idx.column()];
    const int row = idx.row();
    switch (role) {
    case Qt::DisplayRole:
        if (c.checkable)
            return QVariant();
        return display(row, c.field);
    case Qt::CheckStateRole:
        if (c.checkable)
            return get(row, c.field).toBool() ? Qt::Checked : Qt::Unchecked;
        return QVariant();
    case Qt::TextAlignmentRole:
        return QVariant(c.align);
    case Qt::ForegroundRole: {
        if (m_fg < 0)
            return QVariant();
        QVariant v = get(row, m_fg);
        if (v.typeId() == QMetaType::QColor)
            return v;
        QString s = v.toString();
        return s.isEmpty() ? QVariant() : QVariant(QColor(s));
    }
    case Qt::FontRole:
        if (m_bold >= 0 && get(row, m_bold).toBool()) {
            QFont f;
            f.setBold(true);
            return f;
        }
        return QVariant();
    case Qt::ToolTipRole: {
        if (m_tip < 0)
            return QVariant();
        QString t = get(row, m_tip).toString();
        if (t.isEmpty())
            return QVariant();
        /* Rich text so long tooltips wrap. The field holds HTML (callers
         * escape what they insert); "\n" separates lines. */
        return QStringLiteral("<qt>") + QString(t).replace(QLatin1Char('\n'), QStringLiteral("<br>")) +
               QStringLiteral("</qt>");
    }
    case SortRole: {
        QVariant v = get(row, c.sortField >= 0 ? c.sortField : c.field);
        return v;
    }
    case SeverityRole:
        return m_sev >= 0 ? get(row, m_sev) : QVariant(0);
    case KeyRole:
        return m_keys[row];
    default:
        return QVariant();
    }
}

QVariant RowModel::headerData(int section, Qt::Orientation o, int role) const
{
    if (o != Qt::Horizontal || section < 0 || section >= m_columns.size())
        return QVariant();
    if (role == Qt::DisplayRole)
        return m_columns[section].title;
    if (role == Qt::ToolTipRole && !m_columns[section].headerTip.isEmpty())
        return m_columns[section].headerTip;
    if (role == Qt::TextAlignmentRole)
        return QVariant(m_columns[section].align);
    return QVariant();
}

Qt::ItemFlags RowModel::flags(const QModelIndex &idx) const
{
    Qt::ItemFlags f = QAbstractTableModel::flags(idx);
    if (idx.isValid() && idx.column() < m_columns.size() && m_columns[idx.column()].checkable)
        f |= Qt::ItemIsUserCheckable;
    return f;
}

bool RowModel::setData(const QModelIndex &idx, const QVariant &value, int role)
{
    if (!idx.isValid() || role != Qt::CheckStateRole || !m_columns[idx.column()].checkable)
        return false;
    const int field = m_columns[idx.column()].field;
    const bool on = value.toInt() == Qt::Checked;
    set(idx.row(), field, on);
    emit toggled(idx.row(), field, on);
    return true;
}
