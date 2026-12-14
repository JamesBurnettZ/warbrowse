/* conntrack.h - observe the TCP connections the browser engine actually
 * opens. QtWebEngine runs Chromium's network service inside the browser
 * process itself (see setTrackSelf); renderers live in QtWebEngineProcess
 * children, which are watched as well in case a Qt version moves the
 * network service there. Sockets are read from the OS:
 *
 *   Linux    /proc/<pid>/fd and /proc/<pid>/net/tcp{,6}
 *   Windows  GetExtendedTcpTable (owning process of every TCP connection)
 *   macOS    libproc: proc_pidinfo(PROC_PIDLISTFDS) + PROC_PIDFDSOCKETINFO
 *
 * No privileges are needed: the processes are our own children. */
#pragma once

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QObject>
#include <QSet>
#include <QString>

#include <functional>

/* Process name prefix of QtWebEngine's helper processes. Linux truncates
 * process names to 15 characters, hence not the full name. */
#define CONNTRACK_DEFAULT_PREFIX "QtWebEngineProc"

struct ConnEntry {
    QString ip;          /* remote address; IPv4-mapped IPv6 is reported as IPv4 */
    quint16 port = 0;
    QString key;         /* identifies the socket while it stays open */
    int     state = 0;   /* 1 = established (Linux numbering) */
    qint64  pid = 0;
};

struct ProcInfo {
    qint64  pid = 0;
    qint64  ppid = 0;
    QString name;
};

namespace conntrack {

qint64 current_pid();
bool pid_alive(qint64 pid);

/* All processes of this user (pid, parent, executable name). Platform. */
QList<ProcInfo> list_processes();

/* Connected TCP sockets (not listening, remote address set) owned by any
 * of `pids`. Platform. */
QList<ConnEntry> tcp_connections(const QSet<qint64> &pids);

/* PIDs of descendants of `parent` whose name starts with `prefix`, except
 * those that are, or descend from, a process in `exclude`. */
QList<qint64> find_children(qint64 parent, const QString &prefix, const QSet<qint64> &exclude = {});

/* Linux /proc/net/tcp{,6} parser (pure, tested on every platform). When
 * `inodes` is non-null only sockets whose inode is in it are returned.
 * Listening sockets and unconnected ones are skipped; key = the inode. */
QList<ConnEntry> parse_proc_net(const QByteArray &contents, bool ipv6, const QSet<quint64> *inodes);

} // namespace conntrack

class ConnTracker : public QObject
{
    Q_OBJECT
public:
    /* `stale` is true for sockets that already existed when reset() was
     * called (e.g. kept-alive connections of the previous page) and are
     * being re-announced. */
    using Func = std::function<void(const ConnEntry &conn, bool stale)>;

    /* `interval_ms` 0 means poll only on demand. `prefix` empty = QtWebEngine. */
    ConnTracker(int interval_ms, const QString &prefix, Func func, QObject *parent = nullptr);

    void poll();
    void reset();
    /* Number of engine processes currently observed (for diagnostics). */
    int processCount() const { return int(m_pids.size()); }
    /* Never observe these processes or their descendants (the Research
     * window runs its own engine in a separate process tree). */
    void exclude(qint64 pid);
    /* Also observe this process. QtWebEngine runs Chromium's network
     * service in-process (in the browser process, not QtWebEngineProcess),
     * so the page's sockets belong to us; callers must then filter out the
     * connections the application itself makes. */
    void setTrackSelf(bool on) { m_trackSelf = on; }

private:
    void refreshPids();

    struct SockState {
        bool reported = false;
        bool stale = false;
    };
    Func m_func;
    QString m_prefix;
    QList<qint64> m_pids;
    qint64 m_pids_checked = 0;   /* monotonic ms */
    QHash<QString, SockState> m_seen;
    QSet<qint64> m_exclude;
    bool m_trackSelf = false;
};
