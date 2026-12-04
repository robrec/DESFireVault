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
    // With several readers connected, the title says which one this window
    // uses (issue #26: one window per reader).
    title: vaultBackend.readerCount > 1 ? "DESFireVault – " + vaultBackend.readerLabel : "DESFireVault"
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
        // SSH agent mode shows its own page instead of the entries.
        onAgentActiveChanged: root.showForState()
        // The vault wants the network down before it opens.
        onOfflineStepChanged: offlineStep !== "" ? offlineDialog.open() : offlineDialog.close()
    }
    // Readers plugged in or out: title and tray tooltip stay right.
    Timer {
        interval: 5000
        repeat: true
        running: true
        onTriggered: vaultBackend.refreshReaders()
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

    // Clipboard countdown (the backend clears it when the time is up, also
    // when the vault locks and when the app quits).
    property real clipLeftMs: 0
    Timer {
        interval: 250
        repeat: true
        running: vaultBackend.clipboardLabel.length > 0
        triggeredOnStart: true
        onTriggered: {
            root.clipLeftMs = Math.max(0, vaultBackend.clipboardDeadline - Date.now());
            vaultBackend.clipboardTick();
        }
    }
    Connections {
        target: vaultBackend
        function onStateChanged() {
            if (vaultBackend.state !== "unlocked" && vaultBackend.clipboardLabel.length > 0) vaultBackend.clearClipboard();
        }
    }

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
        // A secret in the clipboard: what, how long still, pasted how often.
        Kirigami.InlineMessage {
            id: clipMessage
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: vaultBackend.clipboardLabel.length > 0
            type: vaultBackend.clipboardKeepers.length > 0 ? Kirigami.MessageType.Warning : Kirigami.MessageType.Information
            icon.source: "edit-paste"
            text: qsTr("“%1” is in the clipboard – cleared in %2 s.").arg(vaultBackend.clipboardLabel).arg(Math.ceil(root.clipLeftMs / 1000))
                + (vaultBackend.clipboardReads > 0 ? " " + qsTr("Read %1× since (pasted, or by another program).").arg(vaultBackend.clipboardReads) : "")
                + (vaultBackend.clipboardKeepers.length > 0 ? "\n" + qsTr("%1 keeps a history of the clipboard and may keep a copy.").arg(vaultBackend.clipboardKeepers) : "")
            actions: [
                Kirigami.Action {
                    text: qsTr("Clear now")
                    icon.name: "edit-clear"
                    onTriggered: vaultBackend.clearClipboard()
                }
            ]
        }
        QQC2.ProgressBar {
            Layout.fillWidth: true
            visible: clipMessage.visible
            from: 0
            to: 15000
            value: root.clipLeftMs
        }
        // New entries in the onlooker log: stays until looked at.
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: vaultBackend.observerUnseen > 0
            type: Kirigami.MessageType.Warning
            icon.source: "view-visible"
            text: (vaultBackend.observerUnseen === 1 ? qsTr("1 new event in the onlooker log: something could watch while DESFireVault ran.")
                : qsTr("%1 new events in the onlooker log: something could watch while DESFireVault ran.").arg(vaultBackend.observerUnseen))
            actions: [
                Kirigami.Action {
                    text: qsTr("Show")
                    icon.name: "view-list-details"
                    onTriggered: root.pushPage(observerLogPage)
                },
                Kirigami.Action {
                    text: qsTr("Seen")
                    icon.name: "checkmark"
                    onTriggered: vaultBackend.markObserverSeen(-1)
                }
            ]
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
            // The agent page shows the state; problems show here as well.
            visible: vaultBackend.state === "unlocked" && vaultBackend.agentError.length > 0
            type: Kirigami.MessageType.Warning
            icon.source: "dialog-password"
            text: vaultBackend.agentError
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
        const agent = vaultBackend.state === "unlocked" && vaultBackend.agentActive;
        const s = agent ? "agent" : vaultBackend.state;
        if (s === shownState) {
            return;
        }
        shownState = s;
        pageStack.clear();
        const page = s === "empty" ? setupPage
            : s === "locked" ? unlockPage
            : s === "unlocked" ? entriesPage
            : s === "agent" ? agentPage
            : statusPage;
        pushPage(page);
    }

    // Pages are made here with the page stack as their parent and destroyed
    // when they leave it. Pushing a Component instead lets Kirigami create
    // the page without a parent first ("Created graphical object was not
    // placed in the graphics scene", issue #25).
    property var ownPages: []
    function pushPage(component) {
        const page = component.createObject(pageStack);
        ownPages.push(page);
        pageStack.push(page);
        return page;
    }
    Connections {
        target: root.pageStack
        function onPageRemoved(page) {
            const i = root.ownPages.indexOf(page);
            if (i >= 0) {
                root.ownPages.splice(i, 1);
                page.destroy();
            }
        }
    }

    // The pages.
    Component { id: statusPage; StatusPage { backend: vaultBackend } }
    Component { id: setupPage; SetupPage { backend: vaultBackend } }
    Component { id: unlockPage; UnlockPage { backend: vaultBackend } }
    Component { id: entriesPage; EntriesPage { backend: vaultBackend } }
    property Component addEntryPage: Component { AddEntryPage { backend: vaultBackend } }
    Component { id: infoPage; InfoPage { backend: vaultBackend } }
    function showCardInfo() {
        pushPage(infoPage);
    }
    Component { id: cardSettingsPage; CardSettingsPage { backend: vaultBackend } }
    Component { id: vaultSettingsPage; VaultSettingsPage { backend: vaultBackend } }
    Component { id: agentPage; AgentPage { backend: vaultBackend } }
    Component { id: aboutPage; AboutPage { backend: vaultBackend } }
    Component { id: observerLogPage; ObserverLogPage { backend: vaultBackend } }
    Component { id: readerPage; ReaderPage { backend: vaultBackend } }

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
                onTriggered: root.pushPage(infoPage)
            },
            Kirigami.Action {
                text: qsTr("Card settings")
                icon.name: "configure"
                enabled: root.cardPresent && !vaultBackend.agentActive
                onTriggered: root.pushPage(cardSettingsPage)
            },
            Kirigami.Action {
                text: qsTr("Vault settings")
                icon.name: "document-encrypt"
                enabled: vaultBackend.state === "unlocked" && !vaultBackend.agentActive
                onTriggered: root.pushPage(vaultSettingsPage)
            },
            Kirigami.Action {
                text: qsTr("Lock vault")
                icon.name: "lock"
                enabled: vaultBackend.state === "unlocked"
                onTriggered: vaultBackend.lock()
            },
            Kirigami.Action {
                text: vaultBackend.readerCount > 1 ? qsTr("Reader: %1").arg(vaultBackend.readerLabel) : qsTr("Reader")
                icon.name: "drive-removable-media-usb"
                onTriggered: root.pushPage(readerPage)
            },
            Kirigami.Action {
                text: vaultBackend.observerUnseen > 0 ? qsTr("Onlooker log (%1 new)").arg(vaultBackend.observerUnseen) : qsTr("Onlooker log")
                icon.name: "view-visible"
                onTriggered: root.pushPage(observerLogPage)
            },
            Kirigami.Action {
                separator: true
            },
            Kirigami.Action {
                text: qsTr("About DESFireVault")
                icon.name: "help-about"
                onTriggered: root.pushPage(aboutPage)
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

    // Card type and memory on every page (issue #23).
    footer: QQC2.ToolBar {
        visible: root.cardPresent || vaultBackend.state === "unlocked"
        contentItem: RowLayout {
            spacing: Kirigami.Units.largeSpacing
            Kirigami.Icon {
                source: "auth-sim"
                implicitWidth: Kirigami.Units.iconSizes.small
                implicitHeight: implicitWidth
                opacity: 0.7
            }
            QQC2.Label {
                Layout.fillWidth: true
                elide: Text.ElideRight
                opacity: 0.8
                text: [vaultBackend.cardKind, vaultBackend.cardUid, vaultBackend.capacity]
                    .filter(t => t.length > 0).join("  ·  ")
            }
        }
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
    // happens in the middle of it. A popup in the overlay layer, above
    // every dialog: as a plain item of the window it was drawn behind open
    // dialogs, so "Touch your security key" was hidden while switching
    // two-factor (issue #13).
    QQC2.Popup {
        id: busyPopup
        parent: QQC2.Overlay.overlay
        z: 1000
        visible: vaultBackend.busy || root.touchPrompt
        modal: true
        dim: true
        closePolicy: QQC2.Popup.NoAutoClose
        anchors.centerIn: parent
        width: Math.min(parent.width - Kirigami.Units.gridUnit * 2, Kirigami.Units.gridUnit * 18)
        padding: Kirigami.Units.largeSpacing * 2
        QQC2.Overlay.modal: Rectangle {
            color: Qt.rgba(Kirigami.Theme.backgroundColor.r, Kirigami.Theme.backgroundColor.g, Kirigami.Theme.backgroundColor.b, 0.85)
        }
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
                running: busyPopup.visible
            }
        }
    }

    // Tray icon (StatusNotifierItem on KDE Plasma).
    // --- Tray: icon and tooltip show the state (issue #12) ------------------
    // Something needs attention while the vault is open.
    readonly property bool trayWarning: vaultBackend.state === "unlocked"
        && (vaultBackend.observerLevel >= 3 || vaultBackend.networkBack || vaultBackend.agentError.length > 0)
    readonly property string trayIcon: {
        switch (vaultBackend.state) {
        case "noReader": return "tray-noreader";
        case "noCard": return "tray-nocard";
        case "empty": return "tray-empty";
        case "locked": return "tray-locked";
        case "unlocked":
            if (vaultBackend.agentActive) {
                return root.trayWarning ? "tray-agent-warn"
                    : !vaultBackend.cardPresent ? "tray-agent-away" : "tray-agent";
            }
            return root.trayWarning ? "tray-unlocked-warn"
                : !vaultBackend.cardPresent ? "tray-unlocked-away" : "tray-unlocked";
        default: return "tray-problem"; // notDesfire, unfinished
        }
    }
    readonly property string trayStatus: {
        switch (vaultBackend.state) {
        case "noReader": return qsTr("No reader connected");
        case "noCard": return qsTr("Reader ready - no card on it");
        case "empty": return qsTr("Empty card - a vault can be set up");
        case "locked": return qsTr("Vault locked - card on the reader");
        case "unfinished": return qsTr("The card holds an unfinished vault setup");
        case "notDesfire": return qsTr("The card on the reader is not a DESFire card");
        case "unlocked": {
            const lines = [vaultBackend.agentActive
                ? qsTr("SSH agent active - %1 key(s); the vault is locked for reading").arg(vaultBackend.agentLoaded)
                : qsTr("Vault unlocked")];
            if (!vaultBackend.cardPresent) lines.push(qsTr("The card is not on the reader"));
            if (vaultBackend.networkOff) lines.push(vaultBackend.networkBack ? qsTr("Online again although the vault keeps the network off") : qsTr("Network off"));
            if (vaultBackend.agentError.length > 0) lines.push(vaultBackend.agentError);
            if (vaultBackend.observerLevel >= 3) lines.push(qsTr("Someone may be watching the screen"));
            return lines.join("\n");
        }
        default: return "";
        }
    }

    // KDE notifications, only while the window is not in front (otherwise
    // the banner at the top says it). Not in the first seconds after start.
    property bool notifyReady: false
    property string lastState: ""
    property int lastAgentLoaded: 0
    Timer {
        interval: 4000
        running: true
        onTriggered: {
            root.notifyReady = true;
            root.lastState = vaultBackend.state;
            root.lastAgentLoaded = vaultBackend.agentLoaded;
        }
    }
    function notify(title, text, critical) {
        if (!root.notifyReady || (root.visible && root.active)) {
            return;
        }
        tray.showMessage(title, text,
            critical ? Platform.SystemTrayIcon.Warning : Platform.SystemTrayIcon.Information, 8000);
    }
    Connections {
        target: vaultBackend
        function onStateChanged() {
            const now = vaultBackend.state;
            const before = root.lastState;
            if (!root.notifyReady || now === before) {
                return;
            }
            root.lastState = now;
            if (now === "noReader") {
                root.notify(qsTr("Reader disconnected"), qsTr("The Proxmark3 is no longer connected."), true);
            } else if (before === "noReader") {
                root.notify(qsTr("Reader connected"), root.trayStatus, false);
            } else if (now === "locked" && before !== "unlocked") {
                root.notify(qsTr("Card on the reader"), qsTr("Click here to unlock the vault."), false);
            } else if (now === "empty" || now === "notDesfire" || now === "unfinished") {
                root.notify(qsTr("Card on the reader"), root.trayStatus, now !== "empty");
            }
        }
        function onFinished(op, ok, message) {
            // Locked without the user's click (inactivity, screen lock,
            // other card), or the network came back.
            if ((op === "lock" || op === "network") && message.length > 0) {
                root.notify(qsTr("DESFireVault"), message, !ok);
            }
        }
        function onAgentLoadedChanged() {
            const n = vaultBackend.agentLoaded;
            if (n > 0 && root.lastAgentLoaded === 0) {
                root.notify(qsTr("SSH keys in the agent"), qsTr("%1 SSH key(s) from the vault can be used now.").arg(n), false);
            } else if (n === 0 && root.lastAgentLoaded > 0 && vaultBackend.state === "unlocked") {
                root.notify(qsTr("SSH keys out of the agent"), qsTr("The card is away; the SSH keys come back with it."), false);
            }
            root.lastAgentLoaded = n;
        }
        function onNetworkBackChanged() {
            if (vaultBackend.networkBack) {
                root.notify(qsTr("Online again"), qsTr("The computer is connected to the internet again, although this vault keeps the network off."), true);
            }
        }
        function onObserverLevelChanged() {
            if (vaultBackend.observerLevel >= 3 && vaultBackend.state === "unlocked") {
                root.notify(qsTr("Someone may be watching"), root.observers.map(o => o.text).join("\n"), true);
            }
        }
    }

    Platform.SystemTrayIcon {
        id: tray
        visible: true
        icon.source: Qt.resolvedUrl("../icons/" + root.trayIcon + ".svg")
        tooltip: "DESFireVault\n"
            + (vaultBackend.readerCount > 1 ? qsTr("Reader: %1").arg(vaultBackend.readerLabel) + "\n" : "")
            + root.trayStatus
        onActivated: root.showWindow()
        onMessageClicked: root.showWindow()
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
