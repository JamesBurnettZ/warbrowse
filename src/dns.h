/* dns.h - hostname lookups through the system resolver (the same path the
 * browser uses) or a chosen DNS server over plain UDP port 53. */
#pragma once

#include <QObject>
#include <QString>
#include <QStringList>

#include <functional>

struct DnsResult {
    bool        ok = false;   /* false: lookup failed (error says why) */
    QStringList ips;          /* IPv4 first, then IPv6; empty = no such host */
    QString     error;
};

/* Blocking lookups (call from a worker thread). A name that does not
 * exist is an empty answer, not an error. */
DnsResult dns_resolve_system(const QString &host);
DnsResult dns_resolve_server(const QString &server_ipv4, const QString &host);
/* Reverse (PTR) lookup through the system resolver; empty when none. */
QString   dns_reverse(const QString &ip);

/* Asynchronous variants: the work runs in the global thread pool and
 * `done` is called on the main thread, unless `context` has been
 * destroyed by then. `server` = TM_DNS_SYSTEM or empty for the system
 * resolver. */
void dns_resolve_async(QObject *context, const QString &server, const QString &host,
                       std::function<void(const DnsResult &)> done);
void dns_reverse_async(QObject *context, const QString &ip, std::function<void(const QString &)> done);
/* Drops queued lookups and waits for running ones; call before exit. */
void dns_shutdown();

/* True when both answers are non-empty and share no address. An empty
 * answer is "unknown", not a mismatch. */
bool dns_results_disjoint(const QStringList &a, const QStringList &b);
