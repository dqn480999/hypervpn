#include "client/client.h"
#include "common/endpoint.h"
#include "common/log.h"
#include "common/util.h"

#include <QApplication>
#include <QCloseEvent>
#include <QColor>
#include <QComboBox>
#include <QDateTime>
#include <QFont>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QSettings>
#include <QSpinBox>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>

#include <cstdlib>
#include <deque>
#include <mutex>

#include <pwd.h>
#include <unistd.h>

using namespace hvpn;

static QString user_data_dir() {
    uid_t uid = geteuid();
    const char* su = std::getenv("SUDO_UID");
    const char* pk = std::getenv("PKEXEC_UID");
    if (su && *su) uid = static_cast<uid_t>(std::strtoul(su, nullptr, 10));
    else if (pk && *pk) uid = static_cast<uid_t>(std::strtoul(pk, nullptr, 10));
    if (uid != 0) {
        struct passwd* pw = getpwuid(uid);
        if (pw && pw->pw_dir) {
            return QString::fromLocal8Bit(pw->pw_dir) + "/.config/hvpn";
        }
    }
    const char* home = std::getenv("HOME");
    return QString::fromLocal8Bit(home ? home : "/tmp") + "/.config/hvpn";
}

class MainWindow : public QMainWindow {
public:
    explicit MainWindow(bool no_tun) : no_tun_(no_tun), data_dir_(user_data_dir()) {
        std::filesystem::create_directories(data_dir_.toStdString());
        build_ui();
        load_settings();
        Logger::instance().set_sink([this](LogLevel, const std::string& m) {
            std::lock_guard<std::mutex> g(log_mu_);
            log_queue_.push_back(QString::fromStdString(m));
        });
        timer_ = new QTimer(this);
        connect(timer_, &QTimer::timeout, this, [this] { tick(); });
        timer_->start(400);
        if (geteuid() != 0 && !no_tun_) {
            banner_->setText("Нужны права root для создания TUN. Запустите: sudo -E ./hvpn-client");
            banner_->setStyleSheet("color:#ffb86b");
        }
    }

    ~MainWindow() override {
        Logger::instance().set_sink(nullptr);
        engine_.stop();
    }

protected:
    void closeEvent(QCloseEvent* e) override {
        engine_.stop();
        e->accept();
    }

private:
    void build_ui() {
        setWindowTitle("HyperVPN");
        setMinimumSize(940, 660);
        auto* central = new QWidget(this);
        auto* root = new QVBoxLayout(central);
        root->setContentsMargins(16, 14, 16, 14);
        root->setSpacing(10);

        auto* header = new QHBoxLayout;
        auto* title = new QLabel("HYPERVPN");
        title->setStyleSheet("font-size:20px;font-weight:700;letter-spacing:3px;color:#7fd1ff");
        auto* sub = new QLabel("private relay network");
        sub->setStyleSheet("color:#5b6b7e");
        header->addWidget(title);
        header->addSpacing(10);
        header->addWidget(sub);
        header->addStretch();
        banner_ = new QLabel;
        banner_->setStyleSheet("color:#6f8299");
        header->addWidget(banner_);
        root->addLayout(header);

        auto* conn_box = new QGroupBox("Подключение");
        auto* conn_layout = new QHBoxLayout(conn_box);
        auto* left = new QFormLayout;
        auto* right = new QFormLayout;
        network_ = new QLineEdit(QString::fromLatin1(kDefaultNetwork));
        network_->setPlaceholderText("имя сети");
        password_ = new QLineEdit;
        password_->setEchoMode(QLineEdit::Password);
        password_->setPlaceholderText("пароль сети");
        left->addRow("Сеть", network_);
        left->addRow("Пароль", password_);
        auto* conn_hint = new QLabel("Имя сети и пароль выдаёт владелец сети.\nЛогин создаётся автоматически.");
        conn_hint->setWordWrap(true);
        conn_hint->setStyleSheet("color:#5b6b7e;font-size:11px");
        left->addRow(conn_hint);
        connect_ = new QPushButton("Подключиться");
        connect(connect_, &QPushButton::clicked, this, [this] { toggle_connection(); });
        connect_->setMinimumHeight(38);
        connect_->setStyleSheet("QPushButton{background:#16344d;color:#9fdcff;border:1px solid #2b5a7d;"
                                "border-radius:8px;padding:8px 22px;font-weight:600}"
                                "QPushButton:hover{background:#1d4464}");
        right->addRow("", connect_);
        conn_layout->addLayout(left, 1);
        conn_layout->addSpacing(20);
        conn_layout->addLayout(right, 1);
        root->addWidget(conn_box);

        auto* stats = new QHBoxLayout;
        auto add_stat = [&](const QString& name, QLabel*& value) {
            auto* card = new QWidget;
            auto* v = new QVBoxLayout(card);
            v->setContentsMargins(12, 8, 12, 8);
            auto* k = new QLabel(name);
            k->setStyleSheet("color:#6f8299;font-size:11px;letter-spacing:1px");
            value = new QLabel("-");
            value->setStyleSheet("font-size:17px;color:#eaf3ff");
            v->addWidget(k);
            v->addWidget(value);
            card->setStyleSheet("background:#0e1520;border:1px solid #1c2836;border-radius:9px");
            stats->addWidget(card, 1);
        };
        add_stat("ВАШ IP", ip_);
        add_stat("ПИНГ РЕЛЕЯ", relay_);
        add_stat("ТРАФИК", traffic_);
        add_stat("УЗЛЫ", peers_);
        root->addLayout(stats);

        auto* mid = new QHBoxLayout;
        auto* table_box = new QGroupBox("Участники сети");
        auto* tbl = new QVBoxLayout(table_box);
        table_ = new QTableWidget(0, 6);
        table_->setHorizontalHeaderLabels({"Логин", "Виртуальный IP", "Пинг", "RX", "TX", "Ключ"});
        table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
        for (int i = 1; i < 6; ++i) table_->horizontalHeader()->setSectionResizeMode(i, QHeaderView::ResizeToContents);
        table_->verticalHeader()->setVisible(false);
        table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        table_->setAlternatingRowColors(true);
        tbl->addWidget(table_);
        mid->addWidget(table_box, 3);

        auto* limit_box = new QGroupBox("Ограничение скорости");
        auto* lim = new QFormLayout(limit_box);
        up_ = new QSpinBox;
        up_->setRange(0, 1000000);
        up_->setSuffix(" kbps");
        up_->setValue(10000);
        down_ = new QSpinBox;
        down_->setRange(0, 1000000);
        down_->setSuffix(" kbps");
        down_->setValue(10000);
        lim->addRow("Отдача", up_);
        lim->addRow("Приём", down_);
        auto* apply = new QPushButton("Применить");
        connect(apply, &QPushButton::clicked, this, [this] {
            engine_.set_limits(static_cast<uint32_t>(up_->value()), static_cast<uint32_t>(down_->value()));
            append_log("лимит: " + QString::number(up_->value()) + " / " + QString::number(down_->value()) + " kbps");
        });
        lim->addRow("", apply);
        auto* hint = new QLabel("Для игр достаточно 5-10 Мбит/с.\n0 = без ограничения (в пределах сервера).");
        hint->setWordWrap(true);
        hint->setStyleSheet("color:#5b6b7e;font-size:11px");
        lim->addRow(hint);
        mid->addWidget(limit_box, 1);
        root->addLayout(mid, 2);

        auto* log_box = new QGroupBox("Журнал");
        auto* lb = new QVBoxLayout(log_box);
        log_ = new QPlainTextEdit;
        log_->setReadOnly(true);
        log_->setMaximumBlockCount(500);
        log_->setStyleSheet("font-family:monospace;font-size:11px");
        lb->addWidget(log_);
        root->addWidget(log_box, 1);

        setCentralWidget(central);
        setStyleSheet(
            "QMainWindow,QWidget{background:#0b0f14;color:#dce6f2;font:13px 'DejaVu Sans'}"
            "QGroupBox{border:1px solid #1c2836;border-radius:9px;margin-top:14px;padding:12px;background:#0e1520}"
            "QGroupBox::title{subcontrol-origin:margin;left:12px;padding:0 6px;color:#7b90a8}"
            "QLineEdit,QSpinBox{background:#0a111a;border:1px solid #27384a;border-radius:6px;padding:6px;color:#dce6f2}"
            "QLineEdit:focus,QSpinBox:focus{border-color:#2b7fb8}"
            "QTableWidget{background:#0b121b;alternate-background-color:#0e1622;gridline-color:#16212e;border:0}"
            "QHeaderView::section{background:#101a26;color:#7b90a8;border:0;padding:7px}"
            "QTableWidget::item:selected{background:#16344d;color:#eaf3ff}"
            "QPlainTextEdit{background:#080d13;border:1px solid #16212e;border-radius:6px;color:#9fb3c8}"
            "QPushButton{background:#16344d;color:#9fdcff;border:1px solid #2b5a7d;border-radius:6px;padding:6px 12px}"
            "QPushButton:hover{background:#1d4464}"
            "QPushButton:disabled{background:#141c26;color:#4a5a6b;border-color:#1c2836}");
    }

    void load_settings() {
        QSettings settings(data_dir_ + "/client.ini", QSettings::IniFormat);
        network_->setText(settings.value("network", network_->text()).toString());
        up_->setValue(settings.value("up", 10000).toInt());
        down_->setValue(settings.value("down", 10000).toInt());
    }

    void save_settings() {
        QSettings settings(data_dir_ + "/client.ini", QSettings::IniFormat);
        settings.setValue("network", network_->text());
        settings.setValue("up", up_->value());
        settings.setValue("down", down_->value());
    }

    void append_log(const QString& s) {
        log_->appendPlainText(QDateTime::currentDateTime().toString("HH:mm:ss ") + s);
    }

    void toggle_connection() {
        auto s = engine_.snapshot();
        if (s.running) {
            connect_->setEnabled(false);
            engine_.stop();
            connect_->setEnabled(true);
            connect_->setText("Подключиться");
            return;
        }
        if (!no_tun_ && geteuid() != 0) {
            QMessageBox box(this);
            box.setWindowTitle("Нужны права root");
            box.setText("Для создания сетевого интерфейса нужны права root.\n"
                        "Можно перезапустить приложение через pkexec или выполнить в терминале:\n\n"
                        "sudo -E " + QCoreApplication::applicationFilePath());
            auto* relaunch = box.addButton("Перезапустить с правами", QMessageBox::AcceptRole);
            box.addButton("Отмена", QMessageBox::RejectRole);
            box.exec();
            if (box.clickedButton() == relaunch) {
                QStringList args;
                args << "env"
                     << "DISPLAY=" + qEnvironmentVariable("DISPLAY")
                     << "XAUTHORITY=" + qEnvironmentVariable("XAUTHORITY")
                     << "WAYLAND_DISPLAY=" + qEnvironmentVariable("WAYLAND_DISPLAY")
                     << "XDG_RUNTIME_DIR=" + qEnvironmentVariable("XDG_RUNTIME_DIR");
                if (!qEnvironmentVariableIsEmpty("DISPLAY")) args << "QT_QPA_PLATFORM=xcb";
                args << QCoreApplication::applicationFilePath();
                if (!QProcess::startDetached("pkexec", args)) {
                    QMessageBox::warning(this, "Ошибка", "Не удалось запустить pkexec");
                } else {
                    close();
                }
            }
            return;
        }
        ClientConfig cfg;
        cfg.server = kServerHost;
        cfg.port = kServerPort;
        cfg.network = network_->text().trimmed().toStdString();
        cfg.password = password_->text().toStdString();
        cfg.up_kbps = static_cast<uint32_t>(up_->value());
        cfg.down_kbps = static_cast<uint32_t>(down_->value());
        cfg.no_tun = no_tun_;
        cfg.identity_path = (data_dir_ + "/identity.key").toStdString();
        cfg.known_peers_path = (data_dir_ + "/known_peers").toStdString();
        if (cfg.network.empty() || cfg.password.empty()) {
            QMessageBox::warning(this, "Проверьте поля", "Имя сети и пароль обязательны.");
            return;
        }
        save_settings();
        if (!engine_.start(cfg)) {
            QMessageBox::warning(this, "Ошибка", "Не удалось запустить клиент.");
            return;
        }
        connect_->setText("Отключиться");
        append_log("подключение к " + QString::fromStdString(cfg.server) + ":" + QString::number(cfg.port));
    }

    void tick() {
        {
            std::lock_guard<std::mutex> g(log_mu_);
            while (!log_queue_.empty()) {
                append_log(log_queue_.front());
                log_queue_.pop_front();
            }
        }
        auto s = engine_.snapshot();
        if (s.running && !s.connected) connect_->setText("Отключиться");
        else if (!s.running) connect_->setText("Подключиться");
        connect_->setEnabled(true);
        if (s.connected) {
            ip_->setText(QString::fromStdString(u32_to_ip(s.ip)));
            ip_->setStyleSheet("font-size:17px;color:#5ee0a0");
        } else {
            ip_->setText("-");
            ip_->setStyleSheet("font-size:17px;color:#eaf3ff");
        }
        relay_->setText(s.rtt_ms >= 0 ? QString::number(s.rtt_ms) + " ms" : "-");
        uint64_t now = now_ms();
        if (last_stats_ && now > last_stats_) {
            double dt = static_cast<double>(now - last_stats_) / 1000.0;
            double rxr = static_cast<double>(s.rx - last_rx_) / dt;
            double txr = static_cast<double>(s.tx - last_tx_) / dt;
            traffic_->setText(QString::fromStdString(format_rate(rxr) + " ↓  " + format_rate(txr) + " ↑"));
        }
        last_stats_ = now;
        last_rx_ = s.rx;
        last_tx_ = s.tx;
        peers_->setText(QString::number(s.peers.size()));
        banner_->setText(QString::fromStdString(s.connected ? "online" : (s.error.empty() ? s.status : s.error)));
        banner_->setStyleSheet(s.connected ? "color:#5ee0a0" : (s.error.empty() ? "color:#6f8299" : "color:#ff9aa5"));

        table_->setRowCount(static_cast<int>(s.peers.size()));
        for (size_t i = 0; i < s.peers.size(); ++i) {
            const auto& p = s.peers[i];
            auto set = [&](int col, const QString& text) {
                auto* item = table_->item(static_cast<int>(i), col);
                if (!item) {
                    item = new QTableWidgetItem;
                    table_->setItem(static_cast<int>(i), col, item);
                }
                item->setText(text);
                item->setForeground(p.trusted ? QColor("#dce6f2") : QColor("#ff9aa5"));
            };
            set(0, QString::fromStdString(p.login));
            set(1, QString::fromStdString(u32_to_ip(p.ip)));
            set(2, p.rtt_ms >= 0 ? QString::number(p.rtt_ms) + " ms" : "-");
            set(3, QString::fromStdString(format_bytes(p.rx)));
            set(4, QString::fromStdString(format_bytes(p.tx)));
            set(5, QString::fromStdString(p.fingerprint) + (p.trusted ? "" : "  ИЗМЕНЁН"));
        }
    }

    bool no_tun_;
    QString data_dir_;
    ClientEngine engine_;
    QLineEdit* network_ = nullptr;
    QLineEdit* password_ = nullptr;
    QSpinBox* up_ = nullptr;
    QSpinBox* down_ = nullptr;
    QPushButton* connect_ = nullptr;
    QLabel* banner_ = nullptr;
    QLabel* ip_ = nullptr;
    QLabel* relay_ = nullptr;
    QLabel* traffic_ = nullptr;
    QLabel* peers_ = nullptr;
    QTableWidget* table_ = nullptr;
    QPlainTextEdit* log_ = nullptr;
    QTimer* timer_ = nullptr;
    std::mutex log_mu_;
    std::deque<QString> log_queue_;
    uint64_t last_stats_ = 0;
    uint64_t last_rx_ = 0;
    uint64_t last_tx_ = 0;
};

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    QApplication::setApplicationName("hvpn-client");
    QApplication::setOrganizationName("hvpn");
    bool no_tun = false;
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--no-tun") no_tun = true;
    }
    if (!no_tun && geteuid() != 0 &&
        !qEnvironmentVariableIsSet("HVPN_ELEVATED") &&
        !qEnvironmentVariableIsSet("HVPN_NO_ELEVATE")) {
        QStringList args;
        args << "env"
             << "DISPLAY=" + qEnvironmentVariable("DISPLAY")
             << "XAUTHORITY=" + qEnvironmentVariable("XAUTHORITY")
             << "WAYLAND_DISPLAY=" + qEnvironmentVariable("WAYLAND_DISPLAY")
             << "XDG_RUNTIME_DIR=" + qEnvironmentVariable("XDG_RUNTIME_DIR")
             << "HVPN_ELEVATED=1";
        if (!qEnvironmentVariableIsEmpty("DISPLAY")) args << "QT_QPA_PLATFORM=xcb";
        args << QCoreApplication::applicationFilePath();
        for (int i = 1; i < argc; ++i) args << QString::fromLocal8Bit(argv[i]);
        if (!QProcess::startDetached("pkexec", args)) {
            QMessageBox::critical(nullptr, "HyperVPN",
                                  "Для работы нужны права администратора.\n"
                                  "Запустите приложение через sudo -E или установите pkexec.");
            return 1;
        }
        return 0;
    }
    crypto_init();
    MainWindow w(no_tun);
    w.show();
    return app.exec();
}
