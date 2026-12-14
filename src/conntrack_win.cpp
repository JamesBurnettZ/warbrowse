/* conntrack_win.cpp - processes through the Toolhelp snapshot, sockets
 * through GetExtendedTcpTable (which names the owning process of every
 * TCP connection, no privileges needed). */
#include "conntrack.h"

#include <QHostAddress>
#include <QtEndian>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <tlhelp32.h>

#include <vector>

namespace conntrack {

bool pid_alive(qint64 pid)
{
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, DWORD(pid));
    if (!h)
        return false;
    DWORD code = 0;
    bool alive = GetExitCodeProcess(h, &code) && code == STILL_ACTIVE;
    CloseHandle(h);
    return alive;
}

QList<ProcInfo> list_processes()
{
    QList<ProcInfo> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return out;
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof pe;
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
        ProcInfo p;
        p.pid = qint64(pe.th32ProcessID);
        p.ppid = qint64(pe.th32ParentProcessID);
        p.name = QString::fromWCharArray(pe.szExeFile);
        out << p;
    }
    CloseHandle(snap);
    return out;
}

template <typename Table>
static bool fetch_table(ULONG family, std::vector<unsigned char> &buf)
{
    DWORD size = 0;
    DWORD rc = GetExtendedTcpTable(nullptr, &size, FALSE, family, TCP_TABLE_OWNER_PID_ALL, 0);
    for (int tries = 0; tries < 4; tries++) {
        buf.resize(size + 4096);
        size = DWORD(buf.size());
        rc = GetExtendedTcpTable(buf.data(), &size, FALSE, family, TCP_TABLE_OWNER_PID_ALL, 0);
        if (rc == NO_ERROR)
            return true;
        if (rc != ERROR_INSUFFICIENT_BUFFER)
            return false;
    }
    return false;
}

/* Windows states (MIB_TCP_STATE_*) to the Linux numbering the rest of the
 * code uses (1 = established). */
static int linux_state(DWORD s)
{
    switch (s) {
    case MIB_TCP_STATE_ESTAB: return 1;
    case MIB_TCP_STATE_SYN_SENT: return 2;
    case MIB_TCP_STATE_SYN_RCVD: return 3;
    case MIB_TCP_STATE_FIN_WAIT1: return 4;
    case MIB_TCP_STATE_FIN_WAIT2: return 5;
    case MIB_TCP_STATE_TIME_WAIT: return 6;
    case MIB_TCP_STATE_CLOSED: return 7;
    case MIB_TCP_STATE_CLOSE_WAIT: return 8;
    case MIB_TCP_STATE_LAST_ACK: return 9;
    case MIB_TCP_STATE_LISTEN: return 10;
    case MIB_TCP_STATE_CLOSING: return 11;
    default: return 0;
    }
}

static QString v6_string(const UCHAR *addr)
{
    bool mapped = true;
    for (int i = 0; i < 10; i++)
        mapped &= addr[i] == 0;
    mapped &= addr[10] == 0xff && addr[11] == 0xff;
    if (mapped)
        return QStringLiteral("%1.%2.%3.%4").arg(addr[12]).arg(addr[13]).arg(addr[14]).arg(addr[15]);
    return QHostAddress(reinterpret_cast<const quint8 *>(addr)).toString();
}

QList<ConnEntry> tcp_connections(const QSet<qint64> &pids)
{
    QList<ConnEntry> out;
    std::vector<unsigned char> buf;

    if (fetch_table<MIB_TCPTABLE_OWNER_PID>(AF_INET, buf)) {
        auto *t = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID *>(buf.data());
        for (DWORD i = 0; i < t->dwNumEntries; i++) {
            const MIB_TCPROW_OWNER_PID &r = t->table[i];
            if (!pids.contains(qint64(r.dwOwningPid)) || r.dwState == MIB_TCP_STATE_LISTEN || r.dwRemoteAddr == 0)
                continue;
            ConnEntry e;
            e.ip = QHostAddress(qFromBigEndian(quint32(r.dwRemoteAddr))).toString();
            e.port = ntohs(u_short(r.dwRemotePort));
            e.state = linux_state(r.dwState);
            e.pid = qint64(r.dwOwningPid);
            e.key = QStringLiteral("%1/%2:%3/%4:%5")
                        .arg(e.pid)
                        .arg(QHostAddress(qFromBigEndian(quint32(r.dwLocalAddr))).toString())
                        .arg(ntohs(u_short(r.dwLocalPort)))
                        .arg(e.ip)
                        .arg(e.port);
            out << e;
        }
    }
    if (fetch_table<MIB_TCP6TABLE_OWNER_PID>(AF_INET6, buf)) {
        auto *t = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID *>(buf.data());
        static const UCHAR zero[16] = { 0 };
        for (DWORD i = 0; i < t->dwNumEntries; i++) {
            const MIB_TCP6ROW_OWNER_PID &r = t->table[i];
            if (!pids.contains(qint64(r.dwOwningPid)) || r.dwState == MIB_TCP_STATE_LISTEN ||
                memcmp(r.ucRemoteAddr, zero, 16) == 0)
                continue;
            ConnEntry e;
            e.ip = v6_string(r.ucRemoteAddr);
            e.port = ntohs(u_short(r.dwRemotePort));
            e.state = linux_state(r.dwState);
            e.pid = qint64(r.dwOwningPid);
            e.key = QStringLiteral("%1/[%2]:%3/%4:%5")
                        .arg(e.pid)
                        .arg(v6_string(r.ucLocalAddr))
                        .arg(ntohs(u_short(r.dwLocalPort)))
                        .arg(e.ip)
                        .arg(e.port);
            out << e;
        }
    }
    return out;
}

} // namespace conntrack
