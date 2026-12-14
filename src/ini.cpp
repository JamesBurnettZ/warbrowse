/* ini.cpp - minimal INI reader/writer */
#include "ini.h"

#include <QFile>
#include <QSaveFile>

static QString unescape(const QString &v)
{
    if (!v.contains(QLatin1Char('\\')))
        return v;
    QString out;
    for (int i = 0; i < v.size(); i++) {
        QChar c = v[i];
        if (c == QLatin1Char('\\') && i + 1 < v.size()) {
            QChar n = v[++i];
            switch (n.unicode()) {
            case 'n': out += QLatin1Char('\n'); break;
            case 't': out += QLatin1Char('\t'); break;
            case 'r': out += QLatin1Char('\r'); break;
            case 's': out += QLatin1Char(' '); break;
            case '\\': out += QLatin1Char('\\'); break;
            default: out += c; out += n; break;
            }
        } else {
            out += c;
        }
    }
    return out;
}

static QString escape(const QString &v)
{
    QString out;
    for (int i = 0; i < v.size(); i++) {
        QChar c = v[i];
        switch (c.unicode()) {
        case '\n': out += QLatin1String("\\n"); break;
        case '\t': out += QLatin1String("\\t"); break;
        case '\r': out += QLatin1String("\\r"); break;
        case '\\': out += QLatin1String("\\\\"); break;
        case ' ':
            // Readers trim values: keep leading and trailing spaces.
            out += i == 0 || i == v.size() - 1 ? QLatin1String("\\s") : QLatin1String(" ");
            break;
        default: out += c; break;
        }
    }
    return out;
}

bool IniFile::load(const QString &path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return false;
    m_groups.clear();
    Group *current = nullptr;
    const QList<QByteArray> lines = f.readAll().split('\n');
    for (const QByteArray &raw : lines) {
        QString line = QString::fromUtf8(raw).trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#')) || line.startsWith(QLatin1Char(';')))
            continue;
        if (line.startsWith(QLatin1Char('[')) && line.endsWith(QLatin1Char(']'))) {
            current = &findOrAdd(line.mid(1, line.size() - 2));
            continue;
        }
        int eq = line.indexOf(QLatin1Char('='));
        if (eq <= 0 || !current)
            continue;
        QString key = line.left(eq).trimmed();
        QString value = unescape(line.mid(eq + 1).trimmed());
        bool replaced = false;
        for (auto &e : current->entries) {
            if (e.first == key) {
                e.second = value;
                replaced = true;
                break;
            }
        }
        if (!replaced)
            current->entries.append({ key, value });
    }
    return true;
}

bool IniFile::save(const QString &path, QString *error) const
{
    QString text;
    if (!m_comment.isEmpty()) {
        for (const QString &l : m_comment.split(QLatin1Char('\n')))
            text += QLatin1Char('#') + l + QLatin1Char('\n');
    }
    bool first = true;
    for (const Group &g : m_groups) {
        if (!first || !m_comment.isEmpty())
            text += QLatin1Char('\n');
        first = false;
        text += QLatin1Char('[') + g.name + QLatin1String("]\n");
        for (const auto &e : g.entries)
            text += e.first + QLatin1Char('=') + escape(e.second) + QLatin1Char('\n');
    }
    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly)) {
        if (error)
            *error = f.errorString();
        return false;
    }
    f.write(text.toUtf8());
    if (!f.commit()) {
        if (error)
            *error = f.errorString();
        return false;
    }
    return true;
}

QStringList IniFile::groups() const
{
    QStringList out;
    for (const Group &g : m_groups)
        out << g.name;
    return out;
}

const IniFile::Group *IniFile::find(const QString &group) const
{
    for (const Group &g : m_groups)
        if (g.name == group)
            return &g;
    return nullptr;
}

IniFile::Group &IniFile::findOrAdd(const QString &group)
{
    for (Group &g : m_groups)
        if (g.name == group)
            return g;
    m_groups.append(Group{ group, {} });
    return m_groups.last();
}

bool IniFile::hasKey(const QString &group, const QString &key) const
{
    const Group *g = find(group);
    if (!g)
        return false;
    for (const auto &e : g->entries)
        if (e.first == key)
            return true;
    return false;
}

QString IniFile::value(const QString &group, const QString &key, const QString &def) const
{
    const Group *g = find(group);
    if (!g)
        return def;
    for (const auto &e : g->entries)
        if (e.first == key)
            return e.second;
    return def;
}

bool IniFile::boolValue(const QString &group, const QString &key, bool def) const
{
    if (!hasKey(group, key))
        return def;
    QString v = value(group, key).toLower();
    if (v == QLatin1String("true") || v == QLatin1String("1"))
        return true;
    if (v == QLatin1String("false") || v == QLatin1String("0"))
        return false;
    return def;
}

qint64 IniFile::intValue(const QString &group, const QString &key, qint64 def) const
{
    bool ok = false;
    qint64 v = value(group, key).toLongLong(&ok);
    return ok ? v : def;
}

void IniFile::setValue(const QString &group, const QString &key, const QString &value)
{
    Group &g = findOrAdd(group);
    for (auto &e : g.entries) {
        if (e.first == key) {
            e.second = value;
            return;
        }
    }
    g.entries.append({ key, value });
}

void IniFile::setBool(const QString &group, const QString &key, bool value)
{
    setValue(group, key, value ? QStringLiteral("true") : QStringLiteral("false"));
}

void IniFile::setInt(const QString &group, const QString &key, qint64 value)
{
    setValue(group, key, QString::number(value));
}
