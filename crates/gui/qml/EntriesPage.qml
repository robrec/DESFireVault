// SPDX-License-Identifier: GPL-3.0-or-later
// Unlocked vault: the list of entries.
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

Kirigami.ScrollablePage {
    id: page
    required property var backend
    title: qsTr("Vault")

    readonly property var entries: JSON.parse(backend.entriesJson)

    actions: [
        Kirigami.Action {
            text: qsTr("Add secret")
            icon.name: "list-add"
            onTriggered: page.addEntry()
        },
        Kirigami.Action {
            text: qsTr("Lock")
            icon.name: "lock"
            onTriggered: page.backend.lock()
        }
    ]

    function addEntry() {
        applicationWindow().pageStack.push(applicationWindow().addEntryPage);
    }

    function iconFor(kind) {
        switch (kind) {
        case "bip39": return "wallet-open";
        case "bip39-passphrase": return "dialog-password";
        case "ssh": return "network-server-symbolic";
        default: return "password-copy";
        }
    }

    // Someone may be watching: ask before showing, hide at once if a
    // screen share starts while a secret is shown.
    function askReveal(id) {
        if (page.backend.observerLevel >= 2) {
            watchedDialog.entryId = id;
            watchedDialog.open();
        } else {
            page.backend.reveal(id);
        }
    }

    Connections {
        target: page.backend
        function onRevealed(id, kind, text) {
            revealDialog.show(id, kind, text);
        }
        function onObserverLevelChanged() {
            if (page.backend.observerLevel >= 3 && revealDialog.opened) {
                revealDialog.close();
                applicationWindow().showBanner(qsTr("The secret was hidden: someone may be watching your screen now."), false);
            }
        }
    }

    Kirigami.PromptDialog {
        id: watchedDialog
        property int entryId: -1
        title: qsTr("Someone may be watching")
        subtitle: JSON.parse(page.backend.observersJson).filter(o => o.level !== "info").map(o => "• " + o.text).join("\n")
            + "\n\n" + qsTr("Show the secret anyway?")
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Show anyway")
                icon.name: "view-visible"
                onTriggered: {
                    watchedDialog.close();
                    page.backend.reveal(watchedDialog.entryId);
                }
            }
        ]
    }

    ListView {
        id: list
        model: page.entries
        delegate: QQC2.ItemDelegate {
            id: item
            required property var modelData
            width: ListView.view.width
            contentItem: RowLayout {
                spacing: Kirigami.Units.largeSpacing
                Kirigami.Icon {
                    source: page.iconFor(item.modelData.kind)
                    implicitWidth: Kirigami.Units.iconSizes.medium
                    implicitHeight: implicitWidth
                }
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0
                    QQC2.Label {
                        Layout.fillWidth: true
                        text: item.modelData.label
                        elide: Text.ElideRight
                    }
                    QQC2.Label {
                        Layout.fillWidth: true
                        text: item.modelData.kindLabel + " · " + new Date(item.modelData.created * 1000).toLocaleDateString(Qt.locale(), Locale.ShortFormat)
                            + (item.modelData.inAgent ? " · " + qsTr("in the SSH agent")
                               : item.modelData.agent ? " · " + qsTr("SSH agent: waiting for the card") : "")
                        opacity: 0.7
                        font: Kirigami.Theme.smallFont
                    }
                }
                // SSH keys: into the SSH agent while open and card on the reader.
                QQC2.ToolButton {
                    visible: item.modelData.kind === "ssh"
                    checkable: true
                    checked: item.modelData.agent
                    icon.name: item.modelData.inAgent ? "emblem-checked" : "dialog-password"
                    text: item.modelData.agent ? qsTr("Take out of the SSH agent") : qsTr("Use in the SSH agent")
                    display: QQC2.AbstractButton.IconOnly
                    enabled: !page.backend.busy
                    QQC2.ToolTip.text: (item.modelData.inAgent ? qsTr("In the SSH agent now.")
                            : item.modelData.agent ? qsTr("Goes into the SSH agent while the card is on the reader.")
                            : qsTr("Not in the SSH agent."))
                        + " " + text
                    QQC2.ToolTip.visible: hovered
                    onClicked: page.backend.setAgentEntry(item.modelData.id, !item.modelData.agent)
                }
                QQC2.ToolButton {
                    icon.name: "view-visible"
                    text: qsTr("Show")
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: page.askReveal(item.modelData.id)
                }
                QQC2.ToolButton {
                    icon.name: "edit-delete"
                    text: qsTr("Remove")
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: {
                        removeDialog.entryId = item.modelData.id;
                        removeDialog.entryLabel = item.modelData.label;
                        removeDialog.open();
                    }
                }
            }
            onClicked: page.askReveal(item.modelData.id)
        }

        Kirigami.PlaceholderMessage {
            anchors.centerIn: parent
            width: parent.width - Kirigami.Units.gridUnit * 4
            visible: list.count === 0
            icon.name: "security-high"
            text: qsTr("The vault is empty")
            explanation: qsTr("Add your first secret: a BIP39 seed, a passphrase, a password or an SSH key.")
            helpfulAction: Kirigami.Action {
                text: qsTr("Add secret")
                icon.name: "list-add"
                onTriggered: page.addEntry()
            }
        }
    }

    footer: QQC2.ToolBar {
        contentItem: QQC2.Label {
            text: page.backend.capacity + "  ·  " + page.backend.cardKind + " " + page.backend.cardUid
            opacity: 0.7
            elide: Text.ElideRight
        }
    }

    RevealDialog { id: revealDialog }

    Kirigami.PromptDialog {
        id: removeDialog
        property int entryId: -1
        property string entryLabel: ""
        title: qsTr("Remove entry?")
        subtitle: qsTr("\"%1\" will be removed from the card. This cannot be undone.").arg(entryLabel)
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Remove")
                icon.name: "edit-delete"
                onTriggered: {
                    page.backend.removeEntry(removeDialog.entryId);
                    removeDialog.close();
                }
            }
        ]
    }
}
