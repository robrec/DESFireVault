// SPDX-License-Identifier: GPL-3.0-or-later
// Clipboard for secrets: KDE password hint, read counter, clear only our own.
#include "desfirevault-gui/cpp/clipboard.h"

#include <QClipboard>
#include <QGuiApplication>
#include <QMimeData>

#include <chrono>
#include <mutex>

namespace {
using Clock = std::chrono::steady_clock;
// Reads less than this apart are one read (one program asks for several
// text formats); reads this soon after copying are the desktop itself
// (KDE's clipboard history, KWin passing it on to Xwayland) - not counted.
constexpr auto kSameRead = std::chrono::milliseconds(300);
constexpr auto kDesktop = std::chrono::milliseconds(1000);

std::mutex g_lock;
Clock::time_point g_set;
Clock::time_point g_last;
std::uint32_t g_reads = 0;
bool g_ours = false;

// Counts the times the text is handed out after the first second.
class SecretMime : public QMimeData
{
protected:
    QVariant retrieveData(const QString &mimeType, QMetaType type) const override
    {
        if (mimeType.startsWith(QLatin1String("text/plain")) || mimeType == QLatin1String("UTF8_STRING")
            || mimeType == QLatin1String("TEXT") || mimeType == QLatin1String("STRING")) {
            const std::lock_guard<std::mutex> guard(g_lock);
            const auto now = Clock::now();
            if (now - g_set >= kDesktop && now - g_last >= kSameRead) {
                ++g_reads;
            }
            g_last = now;
        }
        return QMimeData::retrieveData(mimeType, type);
    }
};
}

void clipboard_set_secret(rust::Slice<const std::uint8_t> utf8)
{
    auto *mime = new SecretMime;
    QString text = QString::fromUtf8(reinterpret_cast<const char *>(utf8.data()), static_cast<qsizetype>(utf8.size()));
    mime->setText(text);
    text.fill(QChar(u'\0'));
    // Klipper (and other KDE-aware history tools) skip such entries.
    mime->setData(QStringLiteral("x-kde-passwordManagerHint"), QByteArrayLiteral("secret"));
    {
        const std::lock_guard<std::mutex> guard(g_lock);
        g_reads = 0;
        g_set = Clock::now();
        g_last = Clock::time_point();
    }
    QGuiApplication::clipboard()->setMimeData(mime); // takes ownership
    g_ours = true;
}

std::uint32_t clipboard_reads()
{
    const std::lock_guard<std::mutex> guard(g_lock);
    return g_reads;
}

bool clipboard_clear()
{
    if (!g_ours) {
        return false;
    }
    g_ours = false;
    QClipboard *cb = QGuiApplication::clipboard();
    if (!cb->ownsClipboard()) {
        return false; // the user copied something else meanwhile
    }
    cb->clear();
    return true;
}
