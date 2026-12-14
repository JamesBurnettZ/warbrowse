/* conntrack.cpp - platform-independent part of connection tracking */
#include "conntrack.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QTimer>

namespace conntrack {

qint64 current_pid()
{
    return QCoreApplication::applicationPid();
}

QList<qint64> find_children(qint64 parent, const QString &prefix, const QSet<qint64> &exclude)
{
    const QList<ProcInfo> procs = list_processes();
    QHash<qint64, qint64> ppids;
    for (const ProcInfo &p : procs)
        ppids.insert(p.pid, p.ppid);

    QList<qint64> found;
    for (const ProcInfo &p : procs) {
        if (!p.name.startsWith(prefix) || exclude.contains(p.pid) || p.pid == parent)
            continue;
        /* Walk up the tree: Chromium may spawn through a zygote or sandbox
         * helper. Stop at an excluded process (another browser session). */
        qint64 cur = p.pid;
        for (int depth = 0; depth < 8 && cur > 0; depth++) {
            auto it = ppids.constFind(cur);
            if (it == ppids.constEnd())
                break;
            qint64 up = *it;
            if (up == cur || exclude.contains(up))
                break;
            if (up == parent) {
                found << p.pid;
                break;
            }
            cur = up;
        }
    }
    return found;
}

} // namespace conntrack

/* ------------------------------------------------------------------ */

static qint64 monotonic_ms()
{
    static QElapsedTimer t = [] {
        QElapsedTimer e;
        e.start();
        return e;
    }();
    return t.elapsed();
}

ConnTracker::ConnTracker(int interval_ms, const QString &prefix, Func func, QObject *parent)
    : QObject(parent), m_func(std::move(func)),
      m_prefix(prefix.isEmpty() ? QStringLiteral(CONNTRACK_DEFAULT_PREFIX) : prefix)
{
    if (interval_ms > 0) {
        auto *timer = new QTimer(this);
        connect(timer, &QTimer::timeout, this, &ConnTracker::poll);
        timer->start(interval_ms);
    }
}

void ConnTracker::refreshPids()
{
    qint64 now = monotonic_ms();
    bool dead = false;
    for (qint64 pid : m_pids)
        dead |= !conntrack::pid_alive(pid);
    /* Scanning processes is cheap but not free; rescan every 2 s or on exit. */
    if (!dead && !m_pids.isEmpty() && now - m_pids_checked < 2000)
        return;
    m_pids = conntrack::find_children(conntrack::current_pid(), m_prefix, m_exclude);
    if (m_trackSelf)
        m_pids.prepend(conntrack::current_pid());
    m_pids_checked = now;
}

void ConnTracker::poll()
{
    refreshPids();
    QSet<qint64> pids(m_pids.begin(), m_pids.end());
    QSet<QString> alive;
    if (!pids.isEmpty()) {
        const QList<ConnEntry> conns = conntrack::tcp_connections(pids);
        for (const ConnEntry &e : conns) {
            alive.insert(e.key);
            SockState &s = m_seen[e.key];
            if (!s.reported) {
                s.reported = true;
                m_func(e, s.stale);
            }
        }
    }
    /* Forget closed sockets so the table does not grow forever. */
    for (auto it = m_seen.begin(); it != m_seen.end();) {
        if (!alive.contains(it.key()))
            it = m_seen.erase(it);
        else
            ++it;
    }
}

void ConnTracker::reset()
{
    for (SockState &s : m_seen) {
        s.reported = false;
        s.stale = true;
    }
}

void ConnTracker::exclude(qint64 pid)
{
    if (pid <= 0)
        return;
    m_exclude.insert(pid);
    m_pids_checked = 0;   /* rescan on the next poll */
    m_pids.clear();
}
