/* research.h - the Research window: an ordinary browser for reading up on
 * a domain (double-click a host). It runs as a separate process
 * ("warbrowse --research-window <server>") with its own browser engine,
 * so its traffic is never mixed into the measurement: the main window's
 * connection tracker ignores that process tree. The main window sends it
 * URLs, one per line, over a QLocalSocket. */
#pragma once

#include <QElapsedTimer>
#include <QMainWindow>
#include <QObject>
#include <QStringList>

class QLineEdit;
class QLocalServer;
class QLocalSocket;
class QProcess;
class QProgressBar;
class QToolButton;
class QWebEngineProfile;
class QWebEngineView;

/* Main process side. */
class ResearchClient : public QObject
{
    Q_OBJECT
public:
    explicit ResearchClient(QObject *parent = nullptr);
    ~ResearchClient() override;
    /* Shows `url` in the Research window, starting it if needed. */
    void open(const QString &url);

signals:
    /* The window's process started; its pid (and its children) must not
     * be measured. */
    void processStarted(qint64 pid);

private:
    void flush();

    QLocalServer *m_server;
    QLocalSocket *m_socket = nullptr;
    QProcess *m_process = nullptr;
    QStringList m_pending;
};

/* Research process side. */
class ResearchWindow : public QMainWindow
{
    Q_OBJECT
public:
    explicit ResearchWindow(const QString &server_name);
    ~ResearchWindow() override;

private:
    void load(const QString &url);
    void syncToolbar();
    void bringToFront();

    QLocalSocket *m_socket;
    QWebEngineProfile *m_profile;
    QWebEngineView *m_view;
    QLineEdit *m_url;
    QToolButton *m_back, *m_forward, *m_reload;
    QProgressBar *m_progress;
    QElapsedTimer m_loadTimer;
    bool m_loading = false;
    double m_lastLoadSecs = 0;
};

/* "example.com" -> "https://example.com", words -> a DuckDuckGo search. */
QString normalize_url(const QString &text);

/* Entry point of the research process. */
int research_main(const QString &server_name);
