// SPDX-License-Identifier: GPL-3.0-or-later
// DESFireVault main window: shows the page that fits the card state.
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import Qt.labs.platform as Platform
import org.kde.kirigami as Kirigami
import org.desfirevault

Kirigami.ApplicationWindow {
    id: root
    title: "DESFireVault"
    width: Kirigami.Units.gridUnit * 26
    height: Kirigami.Units.gridUnit * 34
    minimumWidth: Kirigami.Units.gridUnit * 18
    minimumHeight: Kirigami.Units.gridUnit * 22
    // Shown in Component.onCompleted, unless started with --tray (login).
    visible: false

    // "Start at login, in the tray": closing hides the window, the app
    // keeps running in the tray (Quit is in the tray menu).
    onClosing: (close) => {
        if (vaultBackend.autostart) {
            close.accepted = false;
            root.hide();
        }
    }

    function showWindow() {
        root.show();
        root.raise();
        root.requestActivate();
    }

    Backend {
        id: vaultBackend
        Component.onCompleted: vaultBackend.start(vaultBackend.portArgument())
        onStateChanged: root.showForState()
        // The vault wants the network down before it opens.
        onOfflineStepChanged: offlineStep !== "" ? offlineDialog.open() : offlineDialog.close()
    }

    // Results of card operations and hints from the worker.
    property bool touchPrompt: false
    property string bannerText: ""
    property bool bannerOk: true

    function showBanner(text, ok) {
        bannerText = text;
        bannerOk = ok;
        bannerTimer.restart();
    }

    Timer {
        id: bannerTimer
        interval: 5000
        // Successes fade away, errors stay until closed.
        onTriggered: if (root.bannerOk) root.bannerText = ""
    }

    Connections {
        target: vaultBackend
        function onFinished(op, ok, message) {
            root.touchPrompt = false;
            if (message === "pinRequired" || message === "passwordRequired") {
                return; // the page that asked shows the next field
            }
            if (message.length > 0) {
                root.showBanner(message, ok);
            }
        }
        function onTouchNeeded() {
            root.touchPrompt = true;
        }
    }

    // What may be watching (screen sharing, recorders, keyloggers).
    readonly property var observers: JSON.parse(vaultBackend.observersJson).filter(o => o.level !== "info")

    // Messages always appear here, at the top, across the whole window:
    // first the warning about observers (stays while it applies), then the
    // result of the last operation.
    header: ColumnLayout {
        spacing: 0
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: root.observers.length > 0
            type: vaultBackend.observerLevel >= 3 ? Kirigami.MessageType.Error : Kirigami.MessageType.Warning
            icon.source: "dialog-warning"
            text: (vaultBackend.observerLevel >= 3
                    ? qsTr("Do not show or type secrets now - someone may be watching:")
                    : qsTr("Careful - something could be watching:"))
                + "\n" + root.observers.map(o => "• " + o.text).join("\n")
        }
        // The vault stays open without the card; say that it is away.
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: vaultBackend.state === "unlocked" && !vaultBackend.cardPresent
            type: Kirigami.MessageType.Information
            icon.source: "media-eject"
            text: qsTr("The card is not on the reader. The vault stays open; the card is only needed to save changes.")
        }
        // Network off for the open vault, or back on although it should not be.
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: vaultBackend.state === "unlocked" && vaultBackend.networkOff
            type: vaultBackend.networkBack ? Kirigami.MessageType.Warning : Kirigami.MessageType.Information
            icon.source: vaultBackend.networkBack ? "network-wired-activated" : "network-offline"
            text: vaultBackend.networkBack
                ? qsTr("The computer is connected to the internet again, although this vault keeps the network off. Lock the vault, or switch networking off again.")
                : qsTr("The network is off while the vault is open. It comes back when you lock the vault.")
            actions: [
                Kirigami.Action {
                    visible: vaultBackend.networkBack
                    text: qsTr("Lock now")
                    icon.name: "lock"
                    onTriggered: vaultBackend.lock()
                }
            ]
        }
        // SSH keys in the agent: while the vault is open and the card is here.
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: vaultBackend.state === "unlocked" && (vaultBackend.agentLoaded > 0 || vaultBackend.agentWaiting > 0 || vaultBackend.agentError.length > 0)
            type: vaultBackend.agentError.length > 0 ? Kirigami.MessageType.Warning : Kirigami.MessageType.Information
            icon.source: "dialog-password"
            text: vaultBackend.agentError.length > 0 ? vaultBackend.agentError
                : vaultBackend.agentLoaded > 0
                ? qsTr("%1 SSH key(s) in the SSH agent. They leave it when you lock the vault or take the card away.").arg(vaultBackend.agentLoaded)
                : qsTr("SSH keys leave the agent while the card is away; they come back with the card.")
        }
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: root.bannerText.length > 0
            type: root.bannerOk ? Kirigami.MessageType.Positive : Kirigami.MessageType.Error
            text: root.bannerText
            showCloseButton: true
            onVisibleChanged: if (!visible) root.bannerText = ""
        }
    }

    property string shownState: ""

    function showForState() {
        const s = vaultBackend.state;
        if (s === shownState) {
            return;
        }
        shownState = s;
        pageStack.clear();
        const page = s === "empty" ? setupPage
            : s === "locked" ? unlockPage
            : s === "unlocked" ? entriesPage
            : statusPage;
        pageStack.push(page);
    }

    // Pages are created by the page stack from these components.
    Component { id: statusPage; StatusPage { backend: vaultBackend } }
    Component { id: setupPage; SetupPage { backend: vaultBackend } }
    Component { id: unlockPage; UnlockPage { backend: vaultBackend } }
    Component { id: entriesPage; EntriesPage { backend: vaultBackend } }
    property Component addEntryPage: Component { AddEntryPage { backend: vaultBackend } }
    Component { id: infoPage; InfoPage { backend: vaultBackend } }
    Component { id: cardSettingsPage; CardSettingsPage { backend: vaultBackend } }
    Component { id: vaultSettingsPage; VaultSettingsPage { backend: vaultBackend } }

    readonly property bool cardPresent: ["empty", "locked", "unlocked", "unfinished"].indexOf(vaultBackend.state) >= 0 && vaultBackend.cardPresent

    // Menu: card information and card-level settings (opt-ins).
    globalDrawer: Kirigami.GlobalDrawer {
        title: "DESFireVault"
        titleIcon: "security-high"
        isMenu: true
        actions: [
            Kirigami.Action {
                text: qsTr("Card information")
                icon.name: "documentinfo"
                enabled: root.cardPresent
                onTriggered: root.pageStack.push(infoPage)
            },
            Kirigami.Action {
                text: qsTr("Card settings")
                icon.name: "configure"
                enabled: root.cardPresent
                onTriggered: root.pageStack.push(cardSettingsPage)
            },
            Kirigami.Action {
                text: qsTr("Vault settings")
                icon.name: "document-encrypt"
                enabled: vaultBackend.state === "unlocked"
                onTriggered: root.pageStack.push(vaultSettingsPage)
            },
            Kirigami.Action {
                text: qsTr("Lock vault")
                icon.name: "lock"
                enabled: vaultBackend.state === "unlocked"
                onTriggered: vaultBackend.lock()
            },
            Kirigami.Action {
                separator: true
            },
            Kirigami.Action {
                text: qsTr("Start at login, in the tray")
                icon.name: "system-run"
                checkable: true
                checked: vaultBackend.autostart
                tooltip: qsTr("Starts DESFireVault when you log in, only as the tray icon. Closing the window then keeps it running in the tray; quit it from the tray menu.")
                onTriggered: {
                    const problem = vaultBackend.changeAutostart(checked);
                    if (problem.length > 0) {
                        root.showBanner(problem, false);
                    } else {
                        root.showBanner(checked ? qsTr("DESFireVault starts at login, in the tray. Closing the window keeps it running there.")
                                                : qsTr("DESFireVault no longer starts at login; closing the window quits it."), true);
                    }
                    checked = Qt.binding(() => vaultBackend.autostart);
                }
            }
        ]
    }

    Component.onCompleted: {
        showForState();
        if (!vaultBackend.startHidden()) {
            root.show();
        }
    }

    // After the unlock of a vault with "network off while open": nothing is
    // shown before the user continues (network off) or locks again.
    Kirigami.PromptDialog {
        id: offlineDialog
        readonly property bool failed: vaultBackend.offlineStep === "failed"
        title: failed ? qsTr("The network could not be switched off") : qsTr("Disconnect the network?")
        closePolicy: QQC2.Popup.NoAutoClose
        showCloseButton: false
        standardButtons: Kirigami.Dialog.NoButton
        preferredWidth: Kirigami.Units.gridUnit * 24
        subtitle: failed
            ? vaultBackend.offlineError + "\n\n" + qsTr("Lock the vault and check the connection, or open it anyway - then the computer may still be online while secrets are shown.")
            : qsTr("This vault keeps the computer offline while it is open. When you continue, networking is switched off (Wi-Fi, Ethernet, VPN, mobile) until you lock the vault; then it comes back on. Downloads, calls and syncing stop meanwhile.")
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Lock vault")
                icon.name: "lock"
                enabled: !vaultBackend.busy
                onTriggered: vaultBackend.lock()
            },
            Kirigami.Action {
                visible: offlineDialog.failed
                text: qsTr("Open anyway")
                icon.name: "dialog-warning"
                enabled: !vaultBackend.busy
                onTriggered: vaultBackend.openWithNetwork()
            },
            Kirigami.Action {
                visible: !offlineDialog.failed
                text: qsTr("Continue - disconnect")
                icon.name: "network-disconnect"
                enabled: !vaultBackend.busy
                onTriggered: vaultBackend.confirmOffline()
            }
        ]
        RowLayout {
            visible: vaultBackend.busy
            spacing: Kirigami.Units.largeSpacing
            QQC2.BusyIndicator { running: parent.visible }
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: qsTr("Disconnecting the network …") + " " + qsTr("Waiting until no connection to the internet is left.")
            }
        }
    }

    // While the worker talks to card or key: dim the window, show what
    // happens in the middle of it.
    Rectangle {
        anchors.fill: parent
        z: 100
        visible: vaultBackend.busy || root.touchPrompt
        color: Qt.rgba(Kirigami.Theme.backgroundColor.r, Kirigami.Theme.backgroundColor.g, Kirigami.Theme.backgroundColor.b, 0.85)

        // Swallow clicks while busy.
        MouseArea { anchors.fill: parent; hoverEnabled: true }

        Kirigami.AbstractCard {
            anchors.centerIn: parent
            width: Math.min(parent.width - Kirigami.Units.gridUnit * 2, Kirigami.Units.gridUnit * 18)
            contentItem: ColumnLayout {
                spacing: Kirigami.Units.largeSpacing
                Kirigami.Icon {
                    Layout.alignment: Qt.AlignHCenter
                    source: root.touchPrompt ? "auth-sim" : "document-encrypt"
                    implicitWidth: Kirigami.Units.iconSizes.huge
                    implicitHeight: implicitWidth
                    SequentialAnimation on opacity {
                        running: root.touchPrompt
                        loops: Animation.Infinite
                        NumberAnimation { from: 1; to: 0.35; duration: 700 }
                        NumberAnimation { from: 0.35; to: 1; duration: 700 }
                    }
                }
                Kirigami.Heading {
                    Layout.fillWidth: true
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.WordWrap
                    level: 2
                    text: root.touchPrompt ? qsTr("Touch your security key")
                        : vaultBackend.offlineStep === "confirm" ? qsTr("Disconnecting the network …")
                        : vaultBackend.waitingForCard ? qsTr("Put the card on the reader")
                        : qsTr("Working with the card …")
                }
                QQC2.Label {
                    Layout.fillWidth: true
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.WordWrap
                    opacity: 0.7
                    text: root.touchPrompt
                        ? qsTr("Its light blinks - touch the gold contact.")
                        : vaultBackend.offlineStep === "confirm"
                        ? qsTr("Waiting until no connection to the internet is left.")
                        : vaultBackend.waitingForCard
                        ? qsTr("The card is needed to save this. Waiting for it …")
                        : qsTr("Keep the card on the reader.")
                }
                QQC2.BusyIndicator {
                    Layout.alignment: Qt.AlignHCenter
                    running: parent.visible
                }
            }
        }
    }

    // Tray icon (StatusNotifierItem on KDE Plasma).
    Platform.SystemTrayIcon {
        visible: true
        icon.name: vaultBackend.state === "unlocked" ? "security-medium" : "security-high"
        tooltip: vaultBackend.state === "unlocked" ? qsTr("DESFireVault - unlocked") : qsTr("DESFireVault")
        onActivated: root.showWindow()
        menu: Platform.Menu {
            Platform.MenuItem {
                text: qsTr("Show")
                onTriggered: root.showWindow()
            }
            Platform.MenuItem {
                text: qsTr("Lock vault")
                enabled: vaultBackend.state === "unlocked"
                onTriggered: vaultBackend.lock()
            }
            Platform.MenuSeparator {}
            Platform.MenuItem {
                text: qsTr("Quit")
                onTriggered: Qt.quit()
            }
        }
    }
}
