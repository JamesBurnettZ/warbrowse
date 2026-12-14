/* psl.h - registrable domains (eTLD+1) from the bundled Public Suffix List
 * (data/public_suffix_list.dat, https://publicsuffix.org/list/). */
#pragma once

#include <QString>

/* "securepubads.g.doubleclick.net" -> "doubleclick.net",
 * "a.b.example.co.uk" -> "example.co.uk". IP literals, and hosts that are
 * themselves a public suffix, are returned unchanged. Thread-safe. */
QString psl_base_domain(const QString &host);

/* True for IPv4 and IPv6 address literals (with or without brackets). */
bool host_is_ip_literal(const QString &host);
