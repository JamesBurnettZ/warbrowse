/* ini.h - minimal INI reader/writer compatible with the GKeyFile files the
 * GTK version of warbrowse wrote ([group] / key=value / # comments).
 * QSettings is not used because it treats a [General] group specially and
 * rewrites values in its own escaped format. */
#pragma once

#include <QList>
#include <QPair>
#include <QString>
#include <QStringList>

class IniFile
{
public:
    bool load(const QString &path);
    bool save(const QString &path, QString *error = nullptr) const;

    QStringList groups() const;
    bool hasKey(const QString &group, const QString &key) const;
    QString value(const QString &group, const QString &key, const QString &def = QString()) const;
    bool boolValue(const QString &group, const QString &key, bool def) const;
    qint64 intValue(const QString &group, const QString &key, qint64 def) const;

    void setValue(const QString &group, const QString &key, const QString &value);
    void setBool(const QString &group, const QString &key, bool value);
    void setInt(const QString &group, const QString &key, qint64 value);
    void setComment(const QString &comment) { m_comment = comment; }

private:
    struct Group {
        QString name;
        QList<QPair<QString, QString>> entries;
    };
    const Group *find(const QString &group) const;
    Group &findOrAdd(const QString &group);

    QList<Group> m_groups;
    QString m_comment;
};
