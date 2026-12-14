/* rowmodel.h - the table model behind every list in the app: rows keyed
 * by a string, each holding a fixed number of fields (QVariant). Some
 * fields are shown as columns; others carry the sort key, text colour,
 * tooltip or severity of the row. */
#pragma once

#include <QAbstractTableModel>
#include <QHash>
#include <QStringList>
#include <QVariant>
#include <QVector>

class RowModel : public QAbstractTableModel
{
    Q_OBJECT
public:
    enum Roles {
        SortRole = Qt::UserRole + 1,   /* value used for sorting this column */
        SeverityRole,                  /* row severity (int), for the default order */
        KeyRole,
    };

    struct Column {
        QString title;
        int field = 0;
        int sortField = -1;            /* -1 = sort by the displayed field */
        Qt::Alignment align = Qt::AlignLeft | Qt::AlignVCenter;
        bool checkable = false;        /* bool field shown as a check box */
        QString headerTip;
    };

    RowModel(int nfields, const QList<Column> &columns, QObject *parent = nullptr);

    /* Special fields; -1 = not used. */
    void setForegroundField(int f) { m_fg = f; }   /* QColor or colour name */
    void setTooltipField(int f) { m_tip = f; }     /* HTML; "\n" breaks lines */
    void setSeverityField(int f) { m_sev = f; }
    void setBoldField(int f) { m_bold = f; }       /* bool */

    int rowForKey(const QString &key) const { return m_index.value(key, -1); }
    /* Index of the row with this key, appending an empty row if needed. */
    int ensureRow(const QString &key, bool *created = nullptr);
    QString keyAt(int row) const { return m_keys.value(row); }
    QVariant get(int row, int field) const;
    void set(int row, int field, const QVariant &value);
    /* Sets several fields with one change notification. */
    void setFields(int row, const QHash<int, QVariant> &values);
    void removeKey(const QString &key);
    void clear();
    int rows() const { return int(m_keys.size()); }
    const QList<Column> &columns() const { return m_columns; }

    int rowCount(const QModelIndex &parent = {}) const override;
    int columnCount(const QModelIndex &parent = {}) const override;
    QVariant data(const QModelIndex &index, int role) const override;
    QVariant headerData(int section, Qt::Orientation o, int role) const override;
    Qt::ItemFlags flags(const QModelIndex &index) const override;
    bool setData(const QModelIndex &index, const QVariant &value, int role) override;

signals:
    /* A check box column was toggled by the user. */
    void toggled(int row, int field, bool on);

private:
    QString display(int row, int field) const;

    int m_nfields;
    QList<Column> m_columns;
    QStringList m_keys;
    QHash<QString, int> m_index;
    QVector<QVector<QVariant>> m_rows;
    int m_fg = -1, m_tip = -1, m_sev = -1, m_bold = -1;
};

/* Text of a field the way the table shows it (and CSV exports it):
 * bools are "Yes" or empty, numbers in plain decimal. */
QString rowmodel_text(const QVariant &v);
