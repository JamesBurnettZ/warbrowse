/* conntrack_mac.cpp - processes and sockets through libproc (the API
 * lsof uses). Processes of the same user can be inspected without root. */
#include "conntrack.h"

#include <QHostAddress>

#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <libproc.h>
#include <netinet/in.h>
#include <sys/proc_info.h>

#include <vector>

namespace conntrack {

bool pid_alive(qint64 pid)
{
    return kill(pid_t(pid), 0) == 0 || errno == EPERM;
}

QList<ProcInfo> list_processes()
{
    QList<ProcInfo> out;
    int n = proc_listallpids(nullptr, 0);
    if (n <= 0)
        return out;
    std::vector<pid_t> pids(size_t(n) + 64);
    n = proc_listallpids(pids.data(), int(pids.size() * sizeof(pid_t)));
    for (int i = 0; i < n; i++) {
        struct proc_bsdinfo bsd;
        if (proc_pidinfo(pids[size_t(i)], PROC_PIDTBSDINFO, 0, &bsd, sizeof bsd) != int(sizeof bsd))
            continue;   /* another user's process, or gone */
        ProcInfo p;
        p.pid = pids[size_t(i)];
        p.ppid = qint64(bsd.pbi_ppid);
        p.name = QString::fromUtf8(bsd.pbi_name[0] ? bsd.pbi_name : bsd.pbi_comm);
        out << p;
    }
    return out;
}

static QString remote_addr(const struct in_sockinfo &in)
{
    if (in.insi_vflag & INI_IPV4) {
        return QHostAddress(ntohl(in.insi_faddr.ina_46.i46a_addr4.s_addr)).toString();
    }
    const quint8 *b = reinterpret_cast<const quint8 *>(&in.insi_faddr.ina_6);
    bool mapped = true;
    for (int i = 0; i < 10; i++)
        mapped &= b[i] == 0;
    mapped &= b[10] == 0xff && b[11] == 0xff;
    if (mapped)
        return QStringLiteral("%1.%2.%3.%4").arg(b[12]).arg(b[13]).arg(b[14]).arg(b[15]);
    return QHostAddress(b).toString();
}

/* Darwin TSI_S_* states (values from <sys/proc_info.h>; the macro names are
 * inconsistent, e.g. TSI_S__CLOSE_WAIT) to the Linux numbering
 * (1 = established). */
static int linux_state(int s)
{
    switch (s) {
    case 4: return 1;    /* TSI_S_ESTABLISHED */
    case 2: return 2;    /* TSI_S_SYN_SENT */
    case 3: return 3;    /* TSI_S_SYN_RECEIVED */
    case 6: return 4;    /* TSI_S_FIN_WAIT_1 */
    case 9: return 5;    /* TSI_S_FIN_WAIT_2 */
    case 10: return 6;   /* TSI_S_TIME_WAIT */
    case 0: return 7;    /* TSI_S_CLOSED */
    case 5: return 8;    /* TSI_S__CLOSE_WAIT */
    case 8: return 9;    /* TSI_S_LAST_ACK */
    case 1: return 10;   /* TSI_S_LISTEN */
    case 7: return 11;   /* TSI_S_CLOSING */
    default: return 0;
    }
}

QList<ConnEntry> tcp_connections(const QSet<qint64> &pids)
{
    QList<ConnEntry> out;
    for (qint64 pid : pids) {
        int size = proc_pidinfo(pid_t(pid), PROC_PIDLISTFDS, 0, nullptr, 0);
        if (size <= 0)
            continue;
        std::vector<struct proc_fdinfo> fds(size_t(size) / sizeof(struct proc_fdinfo) + 16);
        size = proc_pidinfo(pid_t(pid), PROC_PIDLISTFDS, 0, fds.data(), int(fds.size() * sizeof(struct proc_fdinfo)));
        if (size <= 0)
            continue;
        int nfds = size / int(sizeof(struct proc_fdinfo));
        for (int i = 0; i < nfds; i++) {
            if (fds[size_t(i)].proc_fdtype != PROX_FDTYPE_SOCKET)
                continue;
            struct socket_fdinfo si;
            int fd = fds[size_t(i)].proc_fd;
            if (proc_pidfdinfo(pid_t(pid), fd, PROC_PIDFDSOCKETINFO, &si, sizeof si) != int(sizeof si))
                continue;
            if (si.psi.soi_kind != SOCKINFO_TCP)
                continue;
            const struct tcp_sockinfo &tcp = si.psi.soi_proto.pri_tcp;
            const struct in_sockinfo &in = tcp.tcpsi_ini;
            if (tcp.tcpsi_state == TSI_S_LISTEN || tcp.tcpsi_state == TSI_S_CLOSED)
                continue;
            QString ip = remote_addr(in);
            if (ip == QLatin1String("0.0.0.0") || ip == QLatin1String("::") || ip.isEmpty())
                continue;
            ConnEntry e;
            e.ip = ip;
            e.port = ntohs(uint16_t(in.insi_fport));
            e.state = linux_state(tcp.tcpsi_state);
            e.pid = pid;
            e.key = QStringLiteral("%1/%2/%3:%4/%5")
                        .arg(pid)
                        .arg(fd)
                        .arg(ip)
                        .arg(e.port)
                        .arg(ntohs(uint16_t(in.insi_lport)));
            out << e;
        }
    }
    return out;
}

} // namespace conntrack
