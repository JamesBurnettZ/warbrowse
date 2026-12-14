/* main.cpp - command line and start-up */
#include "blsources.h"
#include "config.h"
#include "mainwindow.h"
#include "research.h"

#include <QApplication>
#include <QCommandLineParser>
#include <QDir>
#include <QIcon>

#include <cstdio>

#ifdef Q_OS_WIN
#include <windows.h>
#include <io.h>
#endif

/* A GUI program on Windows has no console: when started from one, print
 * there (unless the output was redirected, e.g. by a test script). */
static void attach_console()
{
#ifdef Q_OS_WIN
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (out && out != INVALID_HANDLE_VALUE && GetFileType(out) != FILE_TYPE_UNKNOWN)
        return;
    if (AttachConsole(ATTACH_PARENT_PROCESS)) {
        freopen("CONOUT$", "w", stdout);
        freopen("CONOUT$", "w", stderr);
    }
#endif
}

int main(int argc, char **argv)
{
    /* Nothing may be answered from a cache: the back/forward cache would
     * restore pages without fetching anything. */
    QByteArray flags = qgetenv("QTWEBENGINE_CHROMIUM_FLAGS");
    if (!flags.contains("BackForwardCache"))
        flags += " --disable-features=BackForwardCache";
    qputenv("QTWEBENGINE_CHROMIUM_FLAGS", flags.trimmed());

    QCoreApplication::setOrganizationName(QStringLiteral(TM_APP_NAME));
    QCoreApplication::setApplicationName(QStringLiteral(TM_APP_NAME));
    QCoreApplication::setApplicationVersion(QStringLiteral(WARBROWSE_VERSION));
    QApplication app(argc, argv);
    QApplication::setWindowIcon(QIcon(QStringLiteral(":/warbrowse.svg")));
    QApplication::setDesktopFileName(QStringLiteral(TM_APP_ID));

    QCommandLineParser p;
    p.setApplicationDescription(QStringLiteral("Research browser that shows where a web page sends your data."));
    p.addHelpOption();
    p.addVersionOption();
    QCommandLineOption refresh(QStringLiteral("refresh-lists"), QStringLiteral("Download and rebuild the blacklist, then exit"));
    QCommandLineOption dump(QStringLiteral("dump-json"), QStringLiteral("Write the detected hosts as JSON on exit (testing)"),
                            QStringLiteral("FILE"));
    QCommandLineOption report(QStringLiteral("export-report"),
                              QStringLiteral("Write the privacy report file on exit (testing)"), QStringLiteral("FILE"));
    QCommandLineOption markdown(QStringLiteral("export-markdown"),
                                QStringLiteral("Write the tables as Markdown on exit (testing)"), QStringLiteral("FILE"));
    QCommandLineOption quit(QStringLiteral("quit-after"), QStringLiteral("Quit after SECONDS (testing)"),
                            QStringLiteral("SECONDS"));
    QCommandLineOption next(QStringLiteral("next-url"), QStringLiteral("Load URL halfway through --quit-after (testing)"),
                            QStringLiteral("URL"));
    QCommandLineOption clear(QStringLiteral("clear-after"), QStringLiteral("Press Clear after SECONDS (testing)"),
                             QStringLiteral("SECONDS"));
    QCommandLineOption research(QStringLiteral("research-window"), QStringLiteral("(internal)"), QStringLiteral("SERVER"));
    research.setFlags(QCommandLineOption::HiddenFromHelp);
    QCommandLineOption shot(QStringLiteral("screenshot"),
                            QStringLiteral("Save an image of the window just before --quit-after exits"),
                            QStringLiteral("FILE"));
    QCommandLineOption shotTab(QStringLiteral("privacy-tab"),
                               QStringLiteral("Privacy tab to show in --screenshot (0-3)"), QStringLiteral("N"));
    shotTab.setFlags(QCommandLineOption::HiddenFromHelp);
    p.addOptions({ refresh, dump, report, markdown, quit, next, clear, research, shot, shotTab });
    p.addPositionalArgument(QStringLiteral("url"), QStringLiteral("Page to load"), QStringLiteral("[URL]"));
    attach_console();
    p.process(app);

    if (p.isSet(research))
        return research_main(p.value(research));

    TmConfig cfg = tm_config_load();
    BlSources sources = bl_sources_load();

    if (p.isSet(refresh)) {
        unsigned total = 0;
        QString error;
        if (!bl_refresh_sync(sources, true, &total, &error)) {
            fprintf(stderr, "Refresh failed: %s\n", qPrintable(error));
            return 1;
        }
        bl_sources_save(sources);
        for (const BlSource &s : sources)
            if (s.enabled)
                printf("  %-36s %8u entries%s%s\n", qPrintable(s.name), s.entries, s.error.isEmpty() ? "" : "  — ",
                       qPrintable(s.error));
        printf("Blacklist: %u unique domains -> %s\n", total, qPrintable(QDir::toNativeSeparators(bl_blacklist_path())));
        fflush(stdout);
        return 0;
    }

    MainWindow::Options opts;
    opts.dumpPath = p.value(dump);
    opts.reportPath = p.value(report);
    opts.markdownPath = p.value(markdown);
    opts.nextUrl = p.value(next);
    opts.quitAfter = p.value(quit).toInt();
    opts.clearAfter = p.value(clear).toInt();
    opts.screenshotPath = p.value(shot);
    if (p.isSet(shotTab))
        opts.privacyTab = p.value(shotTab).toInt();
    if (!p.positionalArguments().isEmpty())
        opts.initialUrl = p.positionalArguments().first();

    MainWindow w(cfg, sources, opts);
    w.show();
    w.start();
    return app.exec();
}
