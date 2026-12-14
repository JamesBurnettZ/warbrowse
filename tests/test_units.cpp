/* test_units.cpp - unit tests for warbrowse's non-GUI modules.
 *
 * Run with `ctest --test-dir <build> --output-on-failure`. Tests whose
 * names start with "network" need Internet access (1.1.1.1 on port 53 and
 * api.ipinfo.io); set WARBROWSE_OFFLINE=1 to skip them. */
#include "analysis.h"
#include "ask.h"
#include "blocklist.h"
#include "blsources.h"
#include "config.h"
#include "conntrack.h"
#include "dns.h"
#include "geodata.h"
#include "ini.h"
#include "ipinfo.h"
#include "psl.h"
#include "report.h"
#include "rowmodel.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QProcess>
#include <QRegularExpression>
#include <QSignalSpy>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTest>
#include <QThread>
#include <QUrlQuery>

#include <cstring>

#define SKIP_IF_OFFLINE()                                                                                              \
    do {                                                                                                               \
        if (qEnvironmentVariableIsSet("WARBROWSE_OFFLINE"))                                                            \
            QSKIP("WARBROWSE_OFFLINE is set");                                                                         \
    } while (0)

static QString tmp_file(const QString &name)
{
    return tm_cache_dir() + QLatin1Char('/') + name;
}

static bool write_file(const QString &path, const QByteArray &data)
{
    QFile f(path);
    return f.open(QIODevice::WriteOnly | QIODevice::Truncate) && f.write(data) == data.size();
}

/* Child processes for the process-tree tests are this executable itself. */
static QProcess *spawn_child(const QStringList &args)
{
    auto *p = new QProcess;
    p->start(QCoreApplication::applicationFilePath(), args);
    if (!p->waitForStarted(5000))
        qFatal("could not start child");
    return p;
}

static void kill_child(QProcess *p)
{
    p->kill();
    p->waitForFinished(5000);
    delete p;
}

static const QString child_prefix()
{
    /* Linux limits process names to 15 characters. */
    return QFileInfo(QCoreApplication::applicationFilePath()).completeBaseName().left(15);
}

/* A minimal HTTP server for the refresh pipeline. */
class TinyHttp : public QTcpServer
{
public:
    TinyHttp()
    {
        connect(this, &QTcpServer::newConnection, this, [this] {
            while (QTcpSocket *s = nextPendingConnection()) {
                connect(s, &QTcpSocket::readyRead, s, [s] {
                    QByteArray req = s->peek(65536);
                    if (!req.contains("\r\n\r\n"))
                        return;
                    s->readAll();
                    QByteArray path = req.split(' ').value(1);
                    QByteArray body;
                    if (path == "/hosts")
                        body = "# hosts\n0.0.0.0 ads.hosts-list.com\n0.0.0.0 shared.both.com\n";
                    else if (path == "/wild")
                        body = "# wildcard\nwild-list.net\nboth.com\n";
                    QByteArray status = body.isNull() ? "404 Not Found" : "200 OK";
                    s->write("HTTP/1.1 " + status + "\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: " +
                             QByteArray::number(body.size()) + "\r\n\r\n" + body);
                    s->disconnectFromHost();
                });
                connect(s, &QTcpSocket::disconnected, s, &QObject::deleteLater);
            }
        });
    }
};

class TestUnits : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase()
    {
        /* Never touch the real configuration. */
        QVERIFY(qEnvironmentVariableIsSet("WARBROWSE_HOME"));
    }

    /* ---------------------------------------------------------------- */
    /* Blocklist parsing                                                 */
    /* ---------------------------------------------------------------- */

    void blocklistNormalize()
    {
        char out[256];
        struct {
            const char *in, *want;
        } cases[] = {
            { "Example.COM", "example.com" },
            { "ads.example.com.", "ads.example.com" },
            { "_dmarc.example.com", "_dmarc.example.com" },
            { "xn--bcher-kva.example", "xn--bcher-kva.example" },
            { "zip", "zip" },   /* TLD-style entries are allowed */
            { "localhost", nullptr },
            { "0.0.0.0", nullptr },
            { "127.0.0.1", nullptr },
            { "bad..example.com", nullptr },
            { "-bad.example.com", nullptr },
            { "bad-.example.com", nullptr },
            { "sp ace.com", nullptr },
            { "", nullptr },
            { "ip6-localhost", nullptr },
        };
        for (const auto &c : cases) {
            bool ok = bl_normalize_domain(c.in, strlen(c.in), out, sizeof out);
            if (c.want) {
                QVERIFY2(ok, c.in);
                QCOMPARE(QByteArray(out), QByteArray(c.want));
            } else {
                QVERIFY2(!ok, c.in);
            }
        }
        /* Labels over 63 characters are invalid. */
        QByteArray dom = QByteArray(64, 'a') + ".com";
        QVERIFY(!bl_normalize_domain(dom.constData(), size_t(dom.size()), out, sizeof out));
    }

    void blocklistParseFormats()
    {
        const char *text = "\xEF\xBB\xBF# StevenBlack style hosts file\n"
                           "127.0.0.1 localhost\n"
                           "0.0.0.0 0.0.0.0\n"
                           "::1 ip6-localhost ip6-loopback\n"
                           "0.0.0.0 ads.example.com\n"
                           "0.0.0.0\tpixel.example.net   # trailing comment\n"
                           "0.0.0.0 a.multi.com b.multi.com\n"
                           "! adblock comment\n"
                           "[Adblock Plus 2.0]\n"
                           "||abp.example.org^\n"
                           "||abp-pipe.example.org^|\n"
                           "||abp-opts.example.org^$third-party\n"
                           "@@||allowed.example.org^\n"
                           "/regex.*/\n"
                           "*.wild.example.io\n"
                           ".dot.example.io\n"
                           "plain.example.co.uk\r\n"
                           "address=/dnsmasq.example.com/0.0.0.0\n"
                           "server=/dnsmasq2.example.com/\n"
                           "1.2.3.4\n"
                           "two words here\n"
                           "   \n";
        QList<QPair<QByteArray, bool>> got;
        auto collect = [&](const char *d, bool w) { got.append({ QByteArray(d), w }); };
        unsigned n = bl_parse_buffer(text, strlen(text), false, collect);
        auto has = [&](const char *d, bool w) { return got.contains(QPair<QByteArray, bool>(QByteArray(d), w)); };
        QVERIFY(has("ads.example.com", false));
        QVERIFY(has("pixel.example.net", false));
        QVERIFY(has("a.multi.com", false));
        QVERIFY(has("b.multi.com", false));
        QVERIFY(has("abp.example.org", true));
        QVERIFY(has("abp-pipe.example.org", true));
        QVERIFY(has("wild.example.io", true));
        QVERIFY(has("dot.example.io", true));
        QVERIFY(has("plain.example.co.uk", false));
        QVERIFY(has("dnsmasq.example.com", true));
        QVERIFY(has("dnsmasq2.example.com", true));
        QCOMPARE(n, 11u);
        QCOMPARE(got.size(), 11);

        /* With subdomains_default the plain entries become wildcards. */
        got.clear();
        const char *oisd = "# Syntax: Domains (wildcards) without *.\n0-02.net\ndoubleclick.net\n";
        QCOMPARE(bl_parse_buffer(oisd, strlen(oisd), true, collect), 2u);
        QVERIFY(has("doubleclick.net", true));
    }

    /* ---------------------------------------------------------------- */
    /* Blocklist merge + match                                           */
    /* ---------------------------------------------------------------- */

    static Blocklist *buildSample(const QString &path)
    {
        BlBuilder b;
        int hosts = b.addSource(QStringLiteral("Hosts"));
        int wild = b.addSource(QStringLiteral("Wild"));
        int other = b.addSource(QStringLiteral("Other"));
        const char *h = "0.0.0.0 ads.example.com\n0.0.0.0 track.shared.com\n";
        const char *w = "example.net\nshared.com\nfalsepositive.org\n";
        const char *o = "*.example.net\n";
        if (b.addBuffer(hosts, h, strlen(h), false) != 2 || b.addBuffer(wild, w, strlen(w), true) != 3 ||
            b.addBuffer(other, o, strlen(o), false) != 1)
            return nullptr;
        b.addAllow(QStringLiteral("ok.falsepositive.org"));
        if (b.count() != 6)   /* example.net merged across sources */
            return nullptr;
        QString error;
        if (!b.write(path, &error))
            return nullptr;
        return Blocklist::open(path, &error);
    }

    void blocklistMatch()
    {
        std::unique_ptr<Blocklist> bl(buildSample(tmp_file(QStringLiteral("test-blacklist.bin"))));
        QVERIFY(bl);
        QCOMPARE(bl->count(), 6u);
        QCOMPARE(bl->sourceCount(), 3u);
        QCOMPARE(bl->sourceName(1), QStringLiteral("Wild"));

        /* Exact host entries do not cover subdomains or parents. */
        QCOMPARE(bl->match(QStringLiteral("ads.example.com")), 1u << 0);
        QCOMPARE(bl->match(QStringLiteral("ADS.Example.com.")), 1u << 0);
        QCOMPARE(bl->match(QStringLiteral("x.ads.example.com")), 0u);
        QCOMPARE(bl->match(QStringLiteral("example.com")), 0u);

        /* Wildcard entries cover the domain and every subdomain. */
        QCOMPARE(bl->match(QStringLiteral("example.net")), (1u << 1) | (1u << 2));
        QCOMPARE(bl->match(QStringLiteral("a.b.example.net")), (1u << 1) | (1u << 2));
        QCOMPARE(bl->match(QStringLiteral("notexample.net")), 0u);

        /* Masks from several lists combine. */
        QCOMPARE(bl->match(QStringLiteral("track.shared.com")), (1u << 0) | (1u << 1));
        QCOMPARE(bl->maskNames(bl->match(QStringLiteral("track.shared.com"))), QStringLiteral("Hosts, Wild"));

        /* Allowlist wins, including for its subdomains, but not its parent. */
        QCOMPARE(bl->match(QStringLiteral("ok.falsepositive.org")), 0u);
        QCOMPARE(bl->match(QStringLiteral("cdn.ok.falsepositive.org")), 0u);
        QCOMPARE(bl->match(QStringLiteral("bad.falsepositive.org")), 1u << 1);

        QCOMPARE(bl->match(QStringLiteral("1.2.3.4")), 0u);
        QCOMPARE(bl->match(QString()), 0u);
        QCOMPARE(blocklist_match(nullptr, QStringLiteral("example.net")), 0u);
    }

    void blocklistCorruptFile()
    {
        const QString path = tmp_file(QStringLiteral("test-blacklist-corrupt.bin"));
        delete buildSample(path);
        QFile f(path);
        QVERIFY(f.open(QIODevice::ReadOnly));
        QByteArray data = f.readAll();
        f.close();

        QString error;
        BlError code;
        /* Truncated. */
        QVERIFY(write_file(path, data.left(data.size() - 3)));
        QVERIFY(!Blocklist::open(path, &error, &code));
        QCOMPARE(code, BlError::InvalidData);
        /* Wrong magic. */
        data[0] = 'X';
        QVERIFY(write_file(path, data));
        QVERIFY(!Blocklist::open(path, &error, &code));
        QCOMPARE(code, BlError::InvalidData);
        /* Missing. */
        QVERIFY(!Blocklist::open(tmp_file(QStringLiteral("nonexistent/blacklist.bin")), &error, &code));
        QCOMPARE(code, BlError::NotFound);
    }

    void blocklistLargeList()
    {
        /* 300k entries: build and look up quickly. */
        QByteArray s;
        for (int i = 0; i < 300000; i++)
            s += "host" + QByteArray::number(i) + ".tracker" + QByteArray::number(i % 997) + ".com\n";
        QElapsedTimer t;
        t.start();
        BlBuilder b;
        int bit = b.addSource(QStringLiteral("Big"));
        QCOMPARE(b.addBuffer(bit, s.constData(), size_t(s.size()), true), 300000u);
        const QString path = tmp_file(QStringLiteral("test-big.bin"));
        QVERIFY(b.write(path));
        std::unique_ptr<Blocklist> bl(Blocklist::open(path));
        QVERIFY(bl);
        const qint64 build = t.restart();
        for (int i = 0; i < 100000; i++) {
            QString host = QStringLiteral("cdn.host%1.tracker%2.com").arg(i).arg(i % 997);
            if (bl->match(host) != 1u)
                QFAIL(qPrintable(host));
        }
        const qint64 lookups = t.elapsed();
        qInfo("build 300k: %lld ms, 100k lookups: %lld ms", build, lookups);
        QVERIFY(lookups < 2000);
    }

    /* ---------------------------------------------------------------- */
    /* Refresh pipeline against a local HTTP server                      */
    /* ---------------------------------------------------------------- */

    void blocklistRefreshPipeline()
    {
        auto *server = new TinyHttp;
        QVERIFY(server->listen(QHostAddress::LocalHost, 0));
        const QString base = QStringLiteral("http://127.0.0.1:%1/").arg(server->serverPort());
        auto src_new = [](const char *name, const QString &url, BlMatch m, bool enabled) {
            BlSource s;
            s.name = QString::fromLatin1(name);
            s.url = url;
            s.match = m;
            s.enabled = enabled;
            return s;
        };
        BlSources src = { src_new("Hosts list", base + "hosts", BL_MATCH_EXACT, true),
                          src_new("Wild list", base + "wild", BL_MATCH_SUBDOMAINS, true),
                          src_new("Broken", base + "missing", BL_MATCH_SUBDOMAINS, true),
                          src_new("Disabled", base + "wild", BL_MATCH_SUBDOMAINS, false) };
        QVERIFY(write_file(bl_custom_path(), "# mine\nmy-own-tracker.io\n"));
        QVERIFY(write_file(bl_allow_path(), "*.allowed.wild-list.net\n"));

        BlRefresher r;
        QSignalSpy progress(&r, &BlRefresher::progress);
        QSignalSpy done(&r, &BlRefresher::finished);
        r.start(src, true);
        QVERIFY(done.wait(30000));
        QList<QVariant> args = done.takeFirst();
        QVERIFY2(args[0].toBool(), qPrintable(args[2].toString()));
        QCOMPARE(args[1].toUInt(), 6u);   /* 2 + 2 + custom 1 + allow 1 */
        QVERIFY(progress.size() > 3);
        for (const auto &p : progress)
            QVERIFY(p[1].toDouble() >= 0.0 && p[1].toDouble() <= 1.0);
        src = args[3].value<BlSources>();

        QCOMPARE(src[0].entries, 2u);
        QCOMPARE(src[1].entries, 2u);
        QVERIFY(src[0].updated > 0);
        QVERIFY(src[0].error.isEmpty());
        QVERIFY(src[2].error.contains(QLatin1String("404")));

        {
            std::unique_ptr<Blocklist> bl(Blocklist::open(bl_blacklist_path()));
            QVERIFY(bl);
            QCOMPARE(bl->maskNames(bl->match(QStringLiteral("shared.both.com"))), QStringLiteral("Hosts list, Wild list"));
            QCOMPARE(bl->maskNames(bl->match(QStringLiteral("x.my-own-tracker.io"))), QStringLiteral("Custom"));
            QVERIFY(bl->match(QStringLiteral("a.wild-list.net")) != 0);
            QCOMPARE(bl->match(QStringLiteral("cdn.allowed.wild-list.net")), 0u);
            QCOMPARE(bl->match(QStringLiteral("x.ads.hosts-list.com")), 0u);
        }

        /* Offline rebuild uses the cached downloads even when the server is gone. */
        server->close();
        delete server;
        unsigned total = 0;
        QString error;
        QVERIFY(bl_refresh_sync(src, false, &total, &error));
        QCOMPARE(total, 6u);

        /* A failed download falls back to the cached copy. */
        QVERIFY(bl_refresh_sync(src, true, &total, &error));
        QCOMPARE(total, 6u);
        QVERIFY2(src[0].error.contains(QLatin1String("cached copy")), qPrintable(src[0].error));

        /* Save and reload the source configuration. */
        QVERIFY(bl_sources_save(src, &error));
        BlSources loaded = bl_sources_load();
        QCOMPARE(loaded.size(), 4);
        QCOMPARE(loaded[0].name, QStringLiteral("Hosts list"));
        QCOMPARE(loaded[0].match, BL_MATCH_EXACT);
        QCOMPARE(loaded[0].entries, 2u);
        QVERIFY(!loaded[3].enabled);
    }

    void blocklistDefaultSources()
    {
        bool steven = false, oisd = false, hagezi = false;
        for (const BlSource &s : bl_sources_defaults()) {
            QVERIFY(s.url.startsWith(QLatin1String("https://")));
            if (s.enabled && s.name.contains(QLatin1String("StevenBlack")))
                steven = s.match == BL_MATCH_EXACT;
            if (s.enabled && s.name.contains(QLatin1String("OISD")))
                oisd = s.match == BL_MATCH_SUBDOMAINS;
            if (s.enabled && s.name.contains(QLatin1String("HaGeZi")))
                hagezi = s.match == BL_MATCH_SUBDOMAINS;
        }
        QVERIFY(steven && oisd && hagezi);
    }

    /* ---------------------------------------------------------------- */
    /* Public Suffix List                                                */
    /* ---------------------------------------------------------------- */

    void pslBaseDomain()
    {
        QCOMPARE(psl_base_domain(QStringLiteral("securepubads.g.doubleclick.net")), QStringLiteral("doubleclick.net"));
        QCOMPARE(psl_base_domain(QStringLiteral("a.b.example.co.uk")), QStringLiteral("example.co.uk"));
        QCOMPARE(psl_base_domain(QStringLiteral("WWW.Example.COM.")), QStringLiteral("example.com"));
        QCOMPARE(psl_base_domain(QStringLiteral("example.com")), QStringLiteral("example.com"));
        /* Private-section suffixes: every github.io site is its own site. */
        QCOMPARE(psl_base_domain(QStringLiteral("cdn.someone.github.io")), QStringLiteral("someone.github.io"));
        /* The host is itself a suffix. */
        QCOMPARE(psl_base_domain(QStringLiteral("co.uk")), QStringLiteral("co.uk"));
        QCOMPARE(psl_base_domain(QStringLiteral("localhost")), QStringLiteral("localhost"));
        /* Wildcard (*.ck) and exception (!www.ck) rules. */
        QCOMPARE(psl_base_domain(QStringLiteral("a.b.ck")), QStringLiteral("a.b.ck"));
        QCOMPARE(psl_base_domain(QStringLiteral("x.www.ck")), QStringLiteral("www.ck"));
        /* Unlisted TLDs use the implicit "*" rule. */
        QCOMPARE(psl_base_domain(QStringLiteral("a.b.notatld")), QStringLiteral("b.notatld"));
        /* Internationalised suffixes match their punycode form. */
        QCOMPARE(psl_base_domain(QStringLiteral("www.example.xn--p1ai")), QStringLiteral("example.xn--p1ai"));
        /* Addresses are not domains. */
        QCOMPARE(psl_base_domain(QStringLiteral("93.184.216.34")), QStringLiteral("93.184.216.34"));
        QCOMPARE(psl_base_domain(QStringLiteral("2606:4700::1111")), QStringLiteral("2606:4700::1111"));
        QVERIFY(host_is_ip_literal(QStringLiteral("[::1]")));
        QVERIFY(!host_is_ip_literal(QStringLiteral("1.2")));
        QVERIFY(!host_is_ip_literal(QStringLiteral("example.com")));
    }

    /* ---------------------------------------------------------------- */
    /* DNS                                                               */
    /* ---------------------------------------------------------------- */

    void dnsSystem()
    {
        DnsResult r = dns_resolve_system(QStringLiteral("localhost"));
        QVERIFY2(r.ok, qPrintable(r.error));
        QVERIFY(r.ips.contains(QStringLiteral("127.0.0.1")) || r.ips.contains(QStringLiteral("::1")));
        r = dns_resolve_system(QStringLiteral("does-not-exist.invalid"));
        if (r.ok)
            QVERIFY(r.ips.isEmpty());
    }

    void dnsServerErrors()
    {
        DnsResult r = dns_resolve_server(QStringLiteral("not-an-ip"), QStringLiteral("example.com"));
        QVERIFY(!r.ok);
        QVERIFY(!r.error.isEmpty());

        /* 192.0.2.1 (TEST-NET-1) never answers: must fail, not hang forever. */
        QElapsedTimer t;
        t.start();
        r = dns_resolve_server(QStringLiteral("192.0.2.1"), QStringLiteral("example.com"));
        QVERIFY(!r.ok);
        QVERIFY(!r.error.isEmpty());
        QVERIFY(t.elapsed() < 15000);
    }

    void networkDnsServer()
    {
        SKIP_IF_OFFLINE();
        DnsResult r = dns_resolve_server(QStringLiteral("1.1.1.1"), QStringLiteral("one.one.one.one"));
        QVERIFY2(r.ok, qPrintable(r.error));
        QVERIFY(r.ips.contains(QStringLiteral("1.1.1.1")));
        QVERIFY(r.ips.contains(QStringLiteral("1.0.0.1")));
        QVERIFY(r.ips.contains(QStringLiteral("2606:4700:4700::1111")));
        QVERIFY(!r.ips[0].contains(QLatin1Char(':')));   /* A records come before AAAA */

        /* CNAME chains resolve to addresses. */
        r = dns_resolve_server(QStringLiteral("1.1.1.1"), QStringLiteral("www.github.com"));
        QVERIFY2(r.ok, qPrintable(r.error));
        QVERIFY(!r.ips.isEmpty());

        /* NXDOMAIN is an empty answer, not an error. */
        r = dns_resolve_server(QStringLiteral("1.1.1.1"), QStringLiteral("no-such-host.warbrowse-test.invalid"));
        QVERIFY2(r.ok, qPrintable(r.error));
        QVERIFY(r.ips.isEmpty());
    }

    void networkDnsAsyncCompare()
    {
        SKIP_IF_OFFLINE();
        QObject ctx;
        bool got_sys = false, got_cf = false;
        DnsResult sys, cf;
        dns_resolve_async(&ctx, QString(), QStringLiteral("one.one.one.one"), [&](const DnsResult &r) {
            sys = r;
            got_sys = true;
        });
        dns_resolve_async(&ctx, QStringLiteral("1.1.1.1"), QStringLiteral("one.one.one.one"), [&](const DnsResult &r) {
            cf = r;
            got_cf = true;
        });
        QTRY_VERIFY_WITH_TIMEOUT(got_sys && got_cf, 15000);
        QVERIFY(sys.ips.contains(QStringLiteral("1.1.1.1")));
        QVERIFY(!dns_results_disjoint(sys.ips, cf.ips));
        QVERIFY(dns_results_disjoint(sys.ips, { QStringLiteral("203.0.113.9") }));
        QVERIFY(!dns_results_disjoint(sys.ips, {}));   /* empty is "unknown", not a mismatch */
    }

    void dnsAsyncContextGone()
    {
        /* A result for a destroyed context is dropped, not delivered. */
        bool called = false;
        {
            QObject ctx;
            dns_resolve_async(&ctx, QString(), QStringLiteral("localhost"), [&](const DnsResult &) { called = true; });
        }
        QTest::qWait(1500);
        QVERIFY(!called);
    }

    /* ---------------------------------------------------------------- */
    /* ipinfo                                                            */
    /* ---------------------------------------------------------------- */

    void ipinfoParse()
    {
        IpInfo i;
        QString error;
        QVERIFY(ipinfo_parse_json("{\"ip\":\"8.8.8.8\",\"asn\":\"AS15169\",\"as_name\":\"Google LLC\","
                                  "\"as_domain\":\"google.com\",\"country_code\":\"US\",\"country\":\"United States\","
                                  "\"continent_code\":\"NA\",\"continent\":\"North America\"}",
                                  &i, &error));
        QCOMPARE(i.country_code, QStringLiteral("US"));
        QCOMPARE(i.country, QStringLiteral("United States"));
        QCOMPARE(i.asn, QStringLiteral("AS15169"));
        QCOMPARE(i.as_name, QStringLiteral("Google LLC"));
        QVERIFY(!i.bogon);

        QVERIFY(ipinfo_parse_json("{\"ip\":\"1.1.1.1\",\"country\":\"au\",\"org\":\"AS13335 Cloudflare, Inc.\"}", &i, &error));
        QCOMPARE(i.country_code, QStringLiteral("AU"));
        QCOMPARE(i.asn, QStringLiteral("AS13335"));
        QCOMPARE(i.as_name, QStringLiteral("Cloudflare, Inc."));

        QVERIFY(ipinfo_parse_json("{\"ip\":\"10.0.0.1\",\"bogon\":true}", &i, &error));
        QVERIFY(i.bogon);
        QVERIFY(i.country_code.isEmpty());

        QVERIFY(!ipinfo_parse_json("{\"status\":403,\"error\":{\"title\":\"Unknown token\",\"message\":\"Please ensure "
                                   "you've entered the token correctly\"}}",
                                   &i, &error));
        QVERIFY(error.contains(QLatin1String("token")));
        QVERIFY(!ipinfo_parse_json("not json", &i, &error));
        QVERIFY(!ipinfo_parse_json("[1,2]", &i, &error));
    }

    void ipinfoPrivate()
    {
        for (const char *ip : { "10.1.2.3", "127.0.0.1", "192.168.0.10", "172.16.5.4", "172.31.255.255", "169.254.1.1",
                                "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fd00::1234",
                                "::ffff:192.168.1.1", "garbage" })
            QVERIFY2(ip_is_private(QString::fromLatin1(ip)), ip);
        for (const char *ip : { "8.8.8.8", "1.1.1.1", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111",
                                "::ffff:8.8.8.8", "93.184.216.34" })
            QVERIFY2(!ip_is_private(QString::fromLatin1(ip)), ip);
    }

    void networkIpinfoLive()
    {
        SKIP_IF_OFFLINE();
        /* No token ships with warbrowse; CI passes one from a secret. */
        const QString token = tm_ipinfo_token(tm_config_new_defaults());
        if (token.isEmpty())
            QSKIP("WARBROWSE_IPINFO_TOKEN is not set");
        const QString cache = tmp_file(QStringLiteral("test-ipinfo.json"));
        QFile::remove(cache);
        QList<IpInfo> got;
        auto *c = new IpInfoClient(token, cache, [&](const IpInfo &i) { got << i; });

        c->lookup(QStringLiteral("192.168.1.1"));   /* private: answered locally, immediately */
        QCOMPARE(got.size(), 1);
        QVERIFY(got[0].bogon);

        c->lookup(QStringLiteral("8.8.8.8"));
        c->lookup(QStringLiteral("8.8.8.8"));   /* deduplicated while in flight */
        QCOMPARE(c->pending(), 1);
        QTRY_COMPARE_WITH_TIMEOUT(got.size(), 2, 20000);
        QVERIFY2(got[1].error.isEmpty(), qPrintable(got[1].error));
        QCOMPARE(got[1].country_code, QStringLiteral("US"));
        QCOMPARE(got[1].asn, QStringLiteral("AS15169"));

        /* Cached: delivered synchronously, and persisted across clients. */
        c->lookup(QStringLiteral("8.8.8.8"));
        QCOMPARE(got.size(), 3);
        delete c;

        QList<IpInfo> got2;
        c = new IpInfoClient(QString(), cache, [&](const IpInfo &i) { got2 << i; });
        const IpInfo *p = c->peek(QStringLiteral("8.8.8.8"));
        QVERIFY(p);
        QCOMPARE(p->country_code, QStringLiteral("US"));
        /* Without a token, uncached addresses report an error rather than querying. */
        c->lookup(QStringLiteral("9.9.9.9"));
        QCOMPARE(got2.size(), 1);
        QVERIFY(!got2[0].error.isEmpty());
        delete c;
    }

    /* ---------------------------------------------------------------- */
    /* conntrack                                                         */
    /* ---------------------------------------------------------------- */

    void conntrackParse()
    {
        const QByteArray tcp =
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 1111 1 0 100 0 0 10 0\n"
            "   1: 0201A8C0:D2F0 01010101:01BB 01 00000000:00000000 02:000A1B2C 00000000  1000        0 2222 2 0 20 4 30 10 -1\n"
            "   2: 0201A8C0:D2F2 22D8B85D:0050 02 00000001:00000000 01:00000064 00000002  1000        0 3333 2 0 200 0 0 2 -1\n"
            "   3: 0201A8C0:D2F4 08080808:01BB 06 00000000:00000000 03:00001000 00000000     0        0 0 3 0\n";
        QList<ConnEntry> all = conntrack::parse_proc_net(tcp, false, nullptr);
        QCOMPARE(all.size(), 2);   /* LISTEN and inode-0 TIME_WAIT skipped */
        QCOMPARE(all[0].ip, QStringLiteral("1.1.1.1"));
        QCOMPARE(all[0].port, quint16(443));
        QCOMPARE(all[0].key, QStringLiteral("2222"));
        QCOMPARE(all[0].state, 1);
        QCOMPARE(all[1].ip, QStringLiteral("93.184.216.34"));
        QCOMPARE(all[1].port, quint16(80));
        QCOMPARE(all[1].state, 2);

        QSet<quint64> only = { 3333 };
        QList<ConnEntry> filtered = conntrack::parse_proc_net(tcp, false, &only);
        QCOMPARE(filtered.size(), 1);
        QCOMPARE(filtered[0].ip, QStringLiteral("93.184.216.34"));

        const QByteArray tcp6 =
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4444 1 0 100 0 0 10 0\n"
            "   1: 0000000000000000FFFF00000201A8C0:A000 0000000000000000FFFF000022D8B85D:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 5555 1 0 20 4 30 10 -1\n"
            "   2: 00000000000000000000000001000000:A001 00470626000000000000000011110000:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 6666 1 0 20 4 30 10 -1\n";
        QList<ConnEntry> v6 = conntrack::parse_proc_net(tcp6, true, nullptr);
        QCOMPARE(v6.size(), 2);
        QCOMPARE(v6[0].ip, QStringLiteral("93.184.216.34"));   /* v4-mapped */
        QCOMPARE(v6[1].ip, QStringLiteral("2606:4700::1111"));
    }

    void conntrackLiveSocket()
    {
        /* A real connected socket of this process is reported by the OS. */
        QTcpServer server;
        QVERIFY(server.listen(QHostAddress::LocalHost, 0));
        QTcpSocket client;
        client.connectToHost(QHostAddress::LocalHost, server.serverPort());
        QVERIFY(client.waitForConnected(5000));
        QVERIFY(server.waitForNewConnection(5000));
        QTcpSocket *accepted = server.nextPendingConnection();
        QVERIFY(accepted);

        const qint64 me = conntrack::current_pid();
        bool found = false;
        for (int i = 0; i < 20 && !found; i++) {
            for (const ConnEntry &e : conntrack::tcp_connections({ me })) {
                QVERIFY(!e.key.isEmpty());
                QCOMPARE(e.pid, me);
                found |= e.ip == QLatin1String("127.0.0.1") && e.port == server.serverPort() && e.state == 1;
            }
            if (!found)
                QTest::qWait(50);
        }
        QVERIFY(found);
        /* Listening sockets are never reported. */
        for (const ConnEntry &e : conntrack::tcp_connections({ me }))
            QVERIFY(e.ip != QLatin1String("0.0.0.0"));
    }

    void conntrackFindChildren()
    {
        QProcess *p = spawn_child({ QStringLiteral("--child-sleep"), QStringLiteral("10") });
        const qint64 pid = p->processId();
        QList<qint64> found;
        for (int i = 0; i < 50 && found.isEmpty(); i++) {
            found = conntrack::find_children(conntrack::current_pid(), child_prefix());
            if (found.isEmpty())
                QTest::qWait(20);
        }
        QCOMPARE(found, QList<qint64>{ pid });
        QVERIFY(conntrack::pid_alive(pid));
        QVERIFY(conntrack::find_children(conntrack::current_pid(), QStringLiteral(CONNTRACK_DEFAULT_PREFIX)).isEmpty());
        kill_child(p);
        QVERIFY(!conntrack::pid_alive(pid));
    }

    void conntrackExclude()
    {
        /* Stand-ins for browser engine processes: "main" is a direct child;
         * "research" is a child that has a child of its own. Excluding the
         * research process also hides its descendants. */
        ConnTracker t(0, child_prefix(), [](const ConnEntry &, bool) {});
        QProcess *main_proc = spawn_child({ QStringLiteral("--child-sleep"), QStringLiteral("30") });
        QProcess *research = spawn_child({ QStringLiteral("--child-spawn"), QStringLiteral("30") });
        /* main + research + research's child */
        QTRY_COMPARE_WITH_TIMEOUT((t.poll(), t.processCount()), 3, 5000);

        t.exclude(research->processId());
        t.poll();
        QCOMPARE(t.processCount(), 1);

        kill_child(main_proc);
        t.poll();
        QCOMPARE(t.processCount(), 0);
        /* Killing a process does not kill its children on Windows. */
        const QList<qint64> grandchildren = conntrack::find_children(research->processId(), child_prefix());
        QCOMPARE(grandchildren.size(), 1);
        kill_child(research);
        kill_pid(grandchildren[0]);
    }

    static void kill_pid(qint64 pid)
    {
#ifdef Q_OS_WIN
        QProcess::execute(QStringLiteral("taskkill"), { QStringLiteral("/F"), QStringLiteral("/PID"), QString::number(pid) });
#else
        QProcess::execute(QStringLiteral("kill"), { QStringLiteral("-9"), QString::number(pid) });
#endif
    }

    /* ---------------------------------------------------------------- */
    /* Map data                                                          */
    /* ---------------------------------------------------------------- */

    void geoData()
    {
        QString error;
        QVERIFY2(geo_data_load(&error), qPrintable(error));
        const GeoCountry *us = geo_country_lookup(QStringLiteral("us"));
        QVERIFY(us);
        QCOMPARE(us->code, QStringLiteral("US"));
        QVERIFY(us->lon < -60);
        QVERIFY(us->lat > 25);
        /* Natural Earth marks these -99 in ISO_A2; the generator uses ISO_A2_EH. */
        for (const char *cc : { "FR", "NO", "SG", "HK", "LU", "GI" })
            QVERIFY2(geo_country_lookup(QString::fromLatin1(cc)), cc);
        QVERIFY(!geo_country_lookup(QStringLiteral("ZZ")));
        QVERIFY(!geo_country_lookup(QString()));
        QVERIFY(geo_countries_sorted().size() > 240);
        QVERIFY(geo_rings().size() > 200);
    }

    static void checkCurveInside(double x1, double y1, double x2, double y2)
    {
        const double L = 0, T = 0, R = 720, B = 285;
        double cx, cy;
        geo_arc_control(x1, y1, x2, y2, L, T, R, B, &cx, &cy);
        for (int i = 0; i <= 100; i++) {
            double t = i / 100.0, u = 1 - t;
            double x = u * u * x1 + 2 * u * t * cx + t * t * x2;
            double y = u * u * y1 + 2 * u * t * cy + t * t * y2;
            QVERIFY(x >= L && x <= R && y >= T && y <= B);
        }
    }

    void geoArc()
    {
        /* San Francisco -> Tokyo on a 720 px wide map: stays on the map
         * (travels left to right across it) instead of wrapping. */
        double cx, cy;
        geo_arc_control(115, 90, 640, 95, 0, 0, 720, 285, &cx, &cy);
        QVERIFY(cx > 115 && cx < 640);
        QVERIFY(cy < 90);   /* bows upwards */
        checkCurveInside(115, 90, 640, 95);
        checkCurveInside(640, 95, 115, 90);   /* either direction */
        checkCurveInside(5, 5, 715, 280);     /* corner to corner */
        checkCurveInside(360, 2, 380, 2);     /* near the top edge */
        checkCurveInside(100, 100, 100, 100);
        geo_arc_control(640, 95, 115, 90, 0, 0, 720, 285, &cx, &cy);
        QVERIFY(cy < 90);
    }

    /* ---------------------------------------------------------------- */
    /* Config                                                            */
    /* ---------------------------------------------------------------- */

    void configRoundtrip()
    {
        QVERIFY(tm_valid_country_code(QStringLiteral("US")));
        QVERIFY(tm_valid_country_code(QStringLiteral("de")));
        QVERIFY(!tm_valid_country_code(QStringLiteral("USA")));
        QVERIFY(!tm_valid_country_code(QStringLiteral("1A")));
        QVERIFY(!tm_valid_country_code(QString()));
        QVERIFY(tm_valid_dns_server(QStringLiteral("system")));
        QVERIFY(tm_valid_dns_server(QStringLiteral("9.9.9.9")));
        QVERIFY(!tm_valid_dns_server(QStringLiteral("2606:4700:4700::1111")));
        QVERIFY(!tm_valid_dns_server(QStringLiteral("dns.google")));

        TmConfig d = tm_config_new_defaults();
        QCOMPARE(d.originCountry, QStringLiteral("US"));
        QCOMPARE(d.dnsServer, QStringLiteral("1.1.1.1"));
        QVERIFY(d.allowThirdPartyCookies);
        QVERIFY(d.reloadOnce);
        QVERIFY(d.ipinfoToken.isEmpty());   /* no token ships with the app */
        QCOMPARE(d.mapStyle, QStringLiteral("dark"));

        d.originCountry = QStringLiteral("DE");
        d.dnsServer = QStringLiteral("9.9.9.9");
        d.allowThirdPartyCookies = false;
        d.mapStyle = QStringLiteral("light");
        d.listMaxAgeDays = 3;
        d.reloadOnce = false;
        QVERIFY(tm_config_save(d));

        TmConfig l = tm_config_load();
        QCOMPARE(l.originCountry, QStringLiteral("DE"));
        QCOMPARE(l.dnsServer, QStringLiteral("9.9.9.9"));
        QVERIFY(!l.allowThirdPartyCookies);
        QCOMPARE(l.mapStyle, QStringLiteral("light"));
        QCOMPARE(l.listMaxAgeDays, 3);
        QVERIFY(!l.reloadOnce);

        /* Bad values fall back to defaults; lower case country is normalised. */
        const QString path = tm_config_dir() + QStringLiteral("/config.ini");
        QVERIFY(write_file(path, "[general]\norigin_country=gb\ndns_server=bogus\n"));
        QTest::ignoreMessage(QtWarningMsg, QRegularExpression(QStringLiteral("^Invalid dns_server 'bogus'")));
        l = tm_config_load();
        QCOMPARE(l.originCountry, QStringLiteral("GB"));
        QCOMPARE(l.dnsServer, QStringLiteral("1.1.1.1"));

        /* Files written by the GTK version (GKeyFile syntax) still load. */
        QVERIFY(write_file(path, "# warbrowse settings\n[general]\norigin_country=FR\nallow_third_party_cookies=false\n"
                                 "ipinfo_token=abc\\sdef\n"));
        l = tm_config_load();
        QCOMPARE(l.originCountry, QStringLiteral("FR"));
        QVERIFY(!l.allowThirdPartyCookies);
        QCOMPARE(l.ipinfoToken, QStringLiteral("abc def"));

#ifndef Q_OS_WIN
        /* The token lives here, so the file must not be world readable. */
        QVERIFY(tm_config_save(tm_config_new_defaults()));
        QFileDevice::Permissions perm = QFileInfo(path).permissions();
        QVERIFY(!(perm & (QFileDevice::ReadGroup | QFileDevice::ReadOther | QFileDevice::WriteGroup | QFileDevice::WriteOther)));
#endif
    }

    void iniRoundtrip()
    {
        const QString path = tmp_file(QStringLiteral("test.ini"));
        IniFile a;
        a.setComment(QStringLiteral("comment"));
        a.setValue(QStringLiteral("g one"), QStringLiteral("k"), QStringLiteral(" spaced, with\\back\nnewline "));
        a.setBool(QStringLiteral("g one"), QStringLiteral("b"), true);
        a.setInt(QStringLiteral("g two"), QStringLiteral("n"), 1234567890123LL);
        QVERIFY(a.save(path));
        IniFile b;
        QVERIFY(b.load(path));
        QCOMPARE(b.groups(), QStringList({ QStringLiteral("g one"), QStringLiteral("g two") }));
        QCOMPARE(b.value(QStringLiteral("g one"), QStringLiteral("k")), QStringLiteral(" spaced, with\\back\nnewline "));
        QVERIFY(b.boolValue(QStringLiteral("g one"), QStringLiteral("b"), false));
        QCOMPARE(b.intValue(QStringLiteral("g two"), QStringLiteral("n"), 0), 1234567890123LL);
        QVERIFY(!b.hasKey(QStringLiteral("g two"), QStringLiteral("k")));
    }

    /* ---------------------------------------------------------------- */
    /* Privacy analysis                                                  */
    /* ---------------------------------------------------------------- */

    void privacyFpClassify()
    {
        QString t;
        QCOMPARE(fp_classify({}, &t), FP_NONE);

        /* Everyday code: a few screen reads, a little measureText. */
        QCOMPARE(fp_classify({ { "screen.width", 2 }, { "canvas.measureText", 10 } }, &t), FP_LOW);
        QCOMPARE(t, QString());

        QCOMPARE(fp_classify({ { "canvas.toDataURL", 1 } }, &t), FP_POSSIBLE);
        QCOMPARE(t, QStringLiteral("Canvas readout"));

        /* The Stripe-style combination seen in the integration run. */
        QCOMPARE(fp_classify({ { "canvas.toDataURL", 2 }, { "canvas.measureText", 60 }, { "navigator.plugins", 1 },
                               { "navigator.languages", 1 }, { "navigator.hardwareConcurrency", 1 },
                               { "screen.width", 1 }, { "screen.height", 1 }, { "screen.colorDepth", 1 } },
                             &t),
                 FP_LIKELY);
        QVERIFY(t.contains(QLatin1String("Font probing")));
        QVERIFY(t.contains(QLatin1String("Navigator properties")));

        QCOMPARE(fp_classify({ { "webgl.getParameter(UNMASKED_*)", 2 }, { "new OfflineAudioContext", 1 } }), FP_LIKELY);
        QCOMPARE(fp_verdict_label(FP_LIKELY), QStringLiteral("Likely"));
    }

    void privacyIdHeuristic()
    {
        for (const char *id : { "2779d5ed-8233-4a14-877f-34d3b6c1f0aa", "a1B2c3D4e5F6g7H8", "123456789",
                                "fb.1.1729871234567.1234567890", "CAQS0wEAQM4h3C15oshNP08T2rT8MN",
                                "0123456789abcdef0123456789abcdef" })
            QVERIFY2(value_looks_like_id(QString::fromLatin1(id)), id);
        for (const char *v : { "true", "undefined", "en-US", "1", "https://example.com/a1b2c3d4", "accepted",
                               "hello world 12345678", "abcdefghij" })
            QVERIFY2(!value_looks_like_id(QString::fromLatin1(v)), v);
        /* A current unix timestamp is not an identifier. */
        QVERIFY(!value_looks_like_id(QString::number(QDateTime::currentSecsSinceEpoch())));
        QVERIFY(!value_looks_like_id(QString()));
    }

    void privacyLifetime()
    {
        QCOMPARE(format_lifetime(0), QStringLiteral("Session"));
        QCOMPARE(format_lifetime(1800), QStringLiteral("30 min"));
        QCOMPARE(format_lifetime(5 * 3600), QStringLiteral("5 hours"));
        QCOMPARE(format_lifetime(13 * 86400), QStringLiteral("13 days"));
        QCOMPARE(format_lifetime(365 * 86400), QStringLiteral("1 year"));
        QCOMPARE(format_lifetime(2 * 365 * 86400 + 86400), QStringLiteral("2 years"));
    }

    static const Leak *findLeak(const QList<Leak> &leaks, LeakKind kind, const char *param)
    {
        for (const Leak &l : leaks)
            if (l.kind == kind && l.param == QLatin1String(param))
                return &l;
        return nullptr;
    }

    void privacyLeakUrl()
    {
        QHash<QString, QString> known;
        leak_add_known_tokens(known, QStringLiteral("GA1.1.987654321.1600000000"), QStringLiteral("cookie _ga (example.com)"));
        leak_add_known_tokens(known, QStringLiteral("2779d5ed-8233-4a14-877f-34d3b6c1f0aa"),
                              QStringLiteral("cookie _pubcid (example.com)"));
        LeakContext ctx;
        ctx.page_url = QStringLiteral("https://www.example.com/news/article?id=5#top");
        ctx.known = &known;

        const QString url = QStringLiteral(
            "https://tracker.net/collect?dl=https%3A%2F%2Fwww.example.com%2Fnews%2Farticle%3Fid%3D5"
            "&cid=987654321.1600000000&gclid=Cj0KCQiA&em=6b3a55e0261b0304143f805a24924d0c1c44524821305f31d9277843b8a10f4e"
            "&mail=someone%40example.org&sr=1920x1080&uid=Zx81kQ2pL0aa77Bc&v=2&lang=en"
            "&ids=%7B%22pubcid%22%3A%222779d5ed-8233-4a14-877f-34d3b6c1f0aa%22%7D");
        const QList<Leak> l = leak_analyze_url(url, ctx);
        QVERIFY(findLeak(l, LEAK_PAGE_URL, "dl"));
        const Leak *ga = findLeak(l, LEAK_COOKIE_ID, "cid");
        QVERIFY(ga);
        QCOMPARE(ga->source, QStringLiteral("cookie _ga (example.com)"));
        QVERIFY(findLeak(l, LEAK_CLICK_ID, "gclid"));
        QVERIFY(findLeak(l, LEAK_HASHED_EMAIL, "em"));
        QVERIFY(findLeak(l, LEAK_EMAIL, "mail"));
        QVERIFY(findLeak(l, LEAK_SCREEN, "sr"));
        QVERIFY(findLeak(l, LEAK_USER_ID, "uid"));
        const Leak *pub = findLeak(l, LEAK_COOKIE_ID, "ids");
        QVERIFY(pub);
        QCOMPARE(pub->source, QStringLiteral("cookie _pubcid (example.com)"));
        QVERIFY(!findLeak(l, LEAK_USER_ID, "v"));
        QCOMPARE(l.size(), 8);   /* nothing for v= or lang= */

        /* Another site's URL is not the page URL. */
        QCOMPARE(leak_analyze_url(QStringLiteral("https://t.net/p?u=https%3A%2F%2Fother.org%2F"), ctx).size(), 0);
        QCOMPARE(leak_analyze_url(QStringLiteral("not a url"), ctx).size(), 0);
    }

    void privacyLeakBody()
    {
        QHash<QString, QString> known;
        leak_add_known_tokens(known, QStringLiteral("idFromPV_Vkphs3mKGWCPK-Wi1fOT6"), QStringLiteral("cookie bwid (example.com)"));
        LeakContext ctx;
        ctx.page_url = QStringLiteral("https://www.example.com/");
        ctx.known = &known;

        const QList<Leak> j = leak_analyze_body(
            QStringLiteral("{\"site\":{\"page\":\"https://www.example.com/\"},"
                           "\"user\":{\"ext\":{\"eids\":[{\"id\":\"idFromPV_Vkphs3mKGWCPK-Wi1fOT6\"}]},"
                           "\"email\":\"a.b@example.net\"},\"device\":{\"w\":1440,\"h\":900}}"),
            ctx);
        QVERIFY(findLeak(j, LEAK_PAGE_URL, "site.page"));
        QVERIFY(findLeak(j, LEAK_COOKIE_ID, "user.ext.eids.id"));
        QVERIFY(findLeak(j, LEAK_EMAIL, "user.email"));

        /* Form-encoded, multiple hits per line (GA4 batches). */
        const QList<Leak> f = leak_analyze_body(
            QStringLiteral("v=2&dl=https%3A%2F%2Fwww.example.com%2F&sr=1440x900\nen=page_view&fbclid=IwAR123"), ctx);
        QVERIFY(findLeak(f, LEAK_PAGE_URL, "dl"));
        QVERIFY(findLeak(f, LEAK_SCREEN, "sr"));
        QVERIFY(findLeak(f, LEAK_CLICK_ID, "fbclid"));

        QCOMPARE(leak_analyze_body(QStringLiteral("{not json"), ctx).size(), 0);
        QCOMPARE(leak_analyze_body(QString(), ctx).size(), 0);
    }

    void privacyProbeResource()
    {
        QFile f(QStringLiteral(":/probe.js"));
        QVERIFY(f.open(QIODevice::ReadOnly));
        const QByteArray text = f.readAll();
        QVERIFY(text.contains("'__warbrowse__'"));   /* the console bridge */
        QVERIFY(text.contains("__WARBROWSE_PAGE__"));  /* page number placeholder */
        QVERIFY(text.contains("at "));                 /* Chromium stack frames */
        QFile nc(QStringLiteral(":/nocache.js"));
        QVERIFY(nc.open(QIODevice::ReadOnly));
        QVERIFY(nc.readAll().contains("ServiceWorkerContainer"));
    }

    void askUrl()
    {
        const QString url = ask_url(QStringLiteral("doubleclick.net"));
        QVERIFY(url.startsWith(QLatin1String("https://search.brave.com/search?q=")));
        QUrl u(url);
        QVERIFY(u.isValid());
        QCOMPARE(QUrlQuery(u).queryItemValue(QStringLiteral("q"), QUrl::FullyDecoded),
                 QStringLiteral("Give me a short one paragraph summary of doubleclick.net in the context of privacy "
                                "and tracking and give a privacy score between 1 and 5 with 5 being the most serious "
                                "privacy threat. Show us the privacy score before the summary."));
    }

    /* ---------------------------------------------------------------- */
    /* Report                                                            */
    /* ---------------------------------------------------------------- */

    void reportCsv()
    {
        QString s;
        report_csv_field(s, QStringLiteral("plain"));
        s += QLatin1Char(',');
        report_csv_field(s, QStringLiteral("say \"hi\", ok"));
        s += QLatin1Char(',');
        report_csv_field(s, QStringLiteral("two\nlines\r\tend"));
        s += QLatin1Char(',');
        report_csv_field(s, QString());
        s += QLatin1Char(',');
        report_csv_field(s, QStringLiteral("ééééé"), 3);   /* cut by characters, not bytes */
        QCOMPARE(s, QStringLiteral("\"plain\",\"say \"\"hi\"\", ok\",\"two lines  end\",\"\",\"ééé…\""));
    }

    void reportModel()
    {
        RowModel m(3, { RowModel::Column{ "domain", 0 } });
        int r = m.ensureRow(QStringLiteral("a"));
        m.setFields(r, { { 0, QStringLiteral("a.com") }, { 1, 7u }, { 2, qint64(31536000) } });
        r = m.ensureRow(QStringLiteral("b"));
        m.setFields(r, { { 0, QString() }, { 1, 0u }, { 2, qint64(0) } });
        QString s = QStringLiteral("prompt");
        report_csv_model(s, QStringLiteral("Things"), &m, { "domain", "requests", "lifetime_secs" }, { 0, 1, 2 }, 0);
        report_csv_begin(s, QStringLiteral("Empty"), { "domain" });
        QCOMPARE(s, QStringLiteral("prompt\n\nCSV DATA: Things\n\"domain\",\"requests\",\"lifetime_secs\"\n"
                                   "\"a.com\",\"7\",\"31536000\"\n\"\",\"0\",\"0\"\n"
                                   "\nCSV DATA: Empty\n\"domain\"\n"));
        /* Keys stay unique and rows can be removed. */
        QCOMPARE(m.ensureRow(QStringLiteral("a")), 0);
        m.removeKey(QStringLiteral("a"));
        QCOMPARE(m.rows(), 1);
        QCOMPARE(m.rowForKey(QStringLiteral("b")), 0);
    }

    void reportMarkdown()
    {
        /* Cells: one line, Markdown characters escaped, cut by characters. */
        QCOMPARE(report_md_cell(QStringLiteral("a|b\nc *d* _e_ <f>")), QStringLiteral("a\\|b c \\*d\\* \\_e\\_ \\<f\\>"));
        QCOMPARE(report_md_cell(QStringLiteral("ééééé"), 3), QStringLiteral("ééé…"));
        QCOMPARE(report_md_cell(QString()), QString());

        RowModel m(3, { RowModel::Column{ "domain", 0 } });
        m.setSeverityField(2);
        m.setFields(m.ensureRow(QStringLiteral("a")), { { 0, QStringLiteral("low.com") }, { 1, 1u }, { 2, 1 } });
        m.setFields(m.ensureRow(QStringLiteral("b")), { { 0, QStringLiteral("high|pipe.com") }, { 1, true }, { 2, 9 } });
        QString s = QStringLiteral("# Title\n");
        report_md_model(s, QStringLiteral("Things"), &m, { "Domain", "Count" }, { 0, 1 });
        RowModel empty(1, { RowModel::Column{ "x", 0 } });
        report_md_model(s, QStringLiteral("Empty"), &empty, { "X" }, { 0 });
        /* Most severe row first; booleans read "Yes". */
        QCOMPARE(s, QStringLiteral("# Title\n\n## Things (2)\n\n| Domain | Count |\n| --- | --- |\n"
                                   "| high\\|pipe.com | Yes |\n| low.com | 1 |\n\n## Empty (0)\n\n_None._\n"));
    }

    void reportMarkdownPrompt()
    {
        const QString p = report_md_prompt();
        QVERIFY(!p.isEmpty());
        /* Both deliverables, and the tables the data part contains. */
        QVERIFY(p.contains(QLatin1String("## Social post")));
        QVERIFY(p.contains(QLatin1String("280 characters")));
        QVERIFY(p.contains(QLatin1String("# Privacy Report: <site>")));
        for (const char *sec : { "Measurement Summary", "Domains", "Detected Hosts", "Fingerprinting", "Cookies",
                                 "Storage", "Identifier Leakage" })
            QVERIFY2(p.contains(QLatin1String(sec)), sec);
        /* Same scoring as the text report. */
        const QString txt = report_prompt();
        for (const char *key : { "tracker_domains", "fingerprinting_likely_scripts", "third_party_id_cookies",
                                 "leaks_hashed_email", "foreign_countries", "dns_mismatches" }) {
            QVERIFY2(p.contains(QLatin1String(key)), key);
            QVERIFY2(txt.contains(QLatin1String(key)), key);
        }
        QVERIFY(p.trimmed().endsWith(QLatin1String("---")));
    }

    void reportPrompt()
    {
        QString prompt = report_prompt();
        QVERIFY(!prompt.isEmpty());
        /* The prompt names every section the export writes, and ends where the data begins. */
        for (const char *sec : { "Measurement Summary", "Domains", "Detected Hosts", "Fingerprinting", "Cookies",
                                 "Storage", "Identifier Leakage" })
            QVERIFY2(prompt.contains(QLatin1String(sec)), sec);
        QVERIFY(prompt.contains(QLatin1String("FINAL PRIVACY SCORE")));
        QVERIFY(prompt.trimmed().endsWith(QLatin1String("=====")));
        QVERIFY(prompt.contains(QLatin1String("BEGIN MEASUREMENT DATA\n=====")));
    }

    void reportFileName()
    {
        const QDateTime when(QDate(2026, 3, 4), QTime(5, 6, 7));
        QCOMPARE(report_file_name(QStringLiteral("CNN.com"), when), QStringLiteral("privacy-report-cnn.com-20260304-0506.txt"));
        QCOMPARE(report_file_name(QStringLiteral("../evil site"), when),
                 QStringLiteral("privacy-report-.._evil_site-20260304-0506.txt"));
        QCOMPARE(report_file_name(QString(), when), QStringLiteral("privacy-report-session-20260304-0506.txt"));
    }
};

/* Helper modes for the process-tree tests. */
static int child_main(int argc, char **argv)
{
    const int secs = argc > 2 ? atoi(argv[2]) : 10;
    if (strcmp(argv[1], "--child-spawn") == 0) {
        QCoreApplication app(argc, argv);
        QProcess grandchild;
        grandchild.start(QCoreApplication::applicationFilePath(),
                         { QStringLiteral("--child-sleep"), QString::number(secs) });
        grandchild.waitForStarted(5000);
        /* Exit (and take the grandchild along) when killed or after secs. */
        QThread::sleep(static_cast<unsigned long>(secs));
        grandchild.kill();
        grandchild.waitForFinished(2000);
        return 0;
    }
    QThread::sleep(static_cast<unsigned long>(secs));
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && (strcmp(argv[1], "--child-sleep") == 0 || strcmp(argv[1], "--child-spawn") == 0))
        return child_main(argc, argv);
    QCoreApplication app(argc, argv);
    qRegisterMetaType<BlSources>();
    TestUnits t;
    return QTest::qExec(&t, argc, argv);
}

#include "test_units.moc"
