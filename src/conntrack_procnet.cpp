/* conntrack_procnet.cpp - parser for Linux /proc/net/tcp{,6}. Compiled on
 * every platform so the unit tests cover it everywhere. */
#include "conntrack.h"

#include <QHostAddress>
#include <QList>

#include <cstdio>
#include <cstring>

namespace conntrack {

static bool decode_addr(const char *hex, bool ipv6, QString *out)
{
    /* The kernel prints each 32-bit word in host (little-endian) byte order. */
    auto word = [](const char *p) -> quint32 {
        char w[9];
        memcpy(w, p, 8);
        w[8] = '\0';
        return quint32(strtoul(w, nullptr, 16));
    };
    auto bytes_of = [](quint32 v, quint8 *dst) {
        dst[0] = quint8(v & 0xff);
        dst[1] = quint8((v >> 8) & 0xff);
        dst[2] = quint8((v >> 16) & 0xff);
        dst[3] = quint8((v >> 24) & 0xff);
    };
    if (!ipv6) {
        if (strlen(hex) != 8)
            return false;
        quint8 b[4];
        bytes_of(word(hex), b);
        *out = QStringLiteral("%1.%2.%3.%4").arg(b[0]).arg(b[1]).arg(b[2]).arg(b[3]);
        return true;
    }
    if (strlen(hex) != 32)
        return false;
    quint8 a6[16];
    for (int w = 0; w < 4; w++)
        bytes_of(word(hex + w * 8), a6 + w * 4);
    bool mapped = true;
    for (int i = 0; i < 10; i++)
        mapped &= a6[i] == 0;
    mapped &= a6[10] == 0xff && a6[11] == 0xff;
    if (mapped) {
        *out = QStringLiteral("%1.%2.%3.%4").arg(a6[12]).arg(a6[13]).arg(a6[14]).arg(a6[15]);
        return true;
    }
    *out = QHostAddress(a6).toString();
    return true;
}

QList<ConnEntry> parse_proc_net(const QByteArray &contents, bool ipv6, const QSet<quint64> *inodes)
{
    QList<ConnEntry> out;
    const QList<QByteArray> lines = contents.split('\n');
    for (const QByteArray &line : lines) {
        /* sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode */
        char local[64], remote[64];
        unsigned state, uid;
        unsigned long long inode;
        int n = sscanf(line.constData(), " %*u: %63s %63s %x %*s %*s %*s %u %*u %llu", local, remote, &state, &uid,
                       &inode);
        if (n != 5)
            continue;
        if (state == 0x0A || inode == 0)   /* LISTEN, or orphaned TIME_WAIT */
            continue;
        if (inodes && !inodes->contains(quint64(inode)))
            continue;
        char *colon = strchr(remote, ':');
        if (!colon)
            continue;
        *colon = '\0';
        QString ip;
        if (!decode_addr(remote, ipv6, &ip) || ip == QLatin1String("0.0.0.0") || ip == QLatin1String("::"))
            continue;
        ConnEntry e;
        e.ip = ip;
        e.port = quint16(strtoul(colon + 1, nullptr, 16));
        e.key = QString::number(inode);
        e.state = int(state);
        out << e;
    }
    return out;
}

} // namespace conntrack
