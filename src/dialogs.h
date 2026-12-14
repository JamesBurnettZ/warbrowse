/* dialogs.h - Settings dialog and the Blocklists window */
#pragma once

#include <QDialog>
#include <QWidget>

class MainWindow;
class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QSpinBox;
class QTabWidget;
class QTreeView;
class RowModel;

class SettingsDialog : public QDialog
{
    Q_OBJECT
public:
    explicit SettingsDialog(MainWindow *app);
    void accept() override;

private:
    MainWindow *m_app;
    QComboBox *m_country, *m_mapStyle, *m_dns;
    QLineEdit *m_dnsCustom, *m_token;
    QCheckBox *m_cookies, *m_reload;
    QSpinBox *m_age;
};

class BlocklistsWindow : public QWidget
{
    Q_OBJECT
public:
    explicit BlocklistsWindow(MainWindow *app);

protected:
    void closeEvent(QCloseEvent *e) override;

private:
    void fillSources();
    int selectedIndex() const;
    bool editSourceDialog(const QString &title, QString *name, QString *url, int *match);
    void onAdd();
    void onEdit();
    void onRemove();
    void onDefaults();
    void setBusy(bool busy);
    void start(bool download);
    void saveTexts();

    MainWindow *m_app;
    RowModel *m_model;
    QTreeView *m_tree;
    QTabWidget *m_tabs;
    QProgressBar *m_progress;
    QLabel *m_progressLabel;
    QPushButton *m_refresh, *m_rebuild;
    QWidget *m_editBox;
    QPlainTextEdit *m_custom, *m_allow;
};
