/* conntrack_linux.cpp - processes and sockets through /proc */
#include "conntrack.h"

#include <QDir>
#include <QFile>

#include <cstdio>
#include <cstring>
#include <unistd.h>

namespace conntrack {

bool pid_alive(qint64 pid)
{
    return QFileInfo::exists(QStringLiteral("/proc/%1").arg(pid));
}

static bool read_stat(qint64 pid, qint64 *ppid, QString *comm)
{
    QFile f(QStringLiteral("/proc/%1/stat").arg(pid));
    if (!f.open(QIODevice::ReadOnly))
        return false;
    QByteArray text = f.readAll();
    /* pid (comm) state ppid ...; comm may contain spaces and parens. */
    int open = text.indexOf('(');
    int close = text.lastIndexOf(')');
    if (open < 0 || close < open)
        return false;
    *comm = QString::fromUtf8(text.mid(open + 1, close - open - 1));
    int p;
    if (sscanf(text.constData() + close + 1, " %*c %d", &p) != 1)
        return false;
    *ppid = p;
    return true;
}

QList<ProcInfo> list_processes()
{
    QList<ProcInfo> out;
    const QStringList entries = QDir(QStringLiteral("/proc")).entryList(QDir::Dirs | QDir::NoDotAndDotDot);
    for (const QString &name : entries) {
        bool ok = false;
        qint64 pid = name.toLongLong(&ok);
        if (!ok)
            continue;
        ProcInfo p;
        p.pid = pid;
        if (read_stat(pid, &p.ppid, &p.name))
            out << p;
    }
    return out;
}

static QSet<quint64> socket_inodes(qint64 pid)
{
    QSet<quint64> set;
    QString dir = QStringLiteral("/proc/%1/fd").arg(pid);
    const QStringList fds = QDir(dir).entryList(QDir::AllEntries | QDir::NoDotAndDotDot | QDir::System);
    for (const QString &fd : fds) {
        QByteArray path = (dir + QLatin1Char('/') + fd).toLocal8Bit();
        char target[64];
        ssize_t n = readlink(path.constData(), target, sizeof target - 1);
        if (n <= 0)
            continue;
        target[n] = '\0';
        unsigned long long ino;
        if (sscanf(target, "socket:[%llu]", &ino) == 1)
            set.insert(quint64(ino));
    }
    return set;
}

QList<ConnEntry> tcp_connections(const QSet<qint64> &pids)
{
    QList<ConnEntry> out;
    for (qint64 pid : pids) {
        QSet<quint64> inodes = socket_inodes(pid);
        if (inodes.isEmpty())
            continue;
        static const char *files[] = { "tcp", "tcp6" };
        for (int f = 0; f < 2; f++) {
            /* Read the table from the process's own network namespace. */
            QFile file(QStringLiteral("/proc/%1/net/%2").arg(pid).arg(QLatin1String(files[f])));
            if (!file.open(QIODevice::ReadOnly))
                continue;
            QList<ConnEntry> conns = parse_proc_net(file.readAll(), f == 1, &inodes);
            for (ConnEntry &e : conns) {
                e.pid = pid;
                out << e;
            }
        }
    }
    return out;
}

} // namespace conntrack
