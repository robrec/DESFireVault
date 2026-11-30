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
        applicationWindow().pushPage(applicationWindow().addEntryPage);
    }

    function iconFor(kind) {
        switch (kind) {
        case "bip39": return "wallet-open";
        case "bip39-passphrase": return "dialog-password";
        case "ssh": return "application-x-pem-key";
        default: return "password-copy";
        }
    }

    // Someone may be watching: ask before showing, hide at once if a
    // screen share starts while a secret is shown. A BIP39 seed is always
    // asked for first (issue #23): it is the whole wallet.
    function askReveal(entry) {
        if (entry.kind === "bip39") {
            seedDialog.entryId = entry.id;
            seedDialog.open();
        } else if (page.backend.observerLevel >= 2) {
            watchedDialog.entryId = entry.id;
            watchedDialog.open();
        } else {
            page.backend.reveal(entry.id);
        }
    }

    Connections {
        target: page.backend
        function onFinished(op, ok, message) {
            if (op === "rename") {
                renameEntryDialog.error = ok ? "" : message;
                if (ok) renameEntryDialog.close();
            }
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
        id: seedDialog
        property int entryId: -1
        title: qsTr("Show the seed words?")
        subtitle: qsTr("These words are the whole wallet: whoever sees them can take everything in it. Make sure nobody is watching - no one behind you, no camera, no screen sharing or recording.")
            + (page.backend.observerLevel >= 2
               ? "\n\n" + qsTr("Right now:") + "\n" + JSON.parse(page.backend.observersJson).filter(o => o.level !== "info").map(o => "• " + o.text).join("\n")
               : "")
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Nobody is watching - show")
                icon.name: "view-visible"
                onTriggered: {
                    seedDialog.close();
                    page.backend.reveal(seedDialog.entryId);
                }
            }
        ]
    }

    Kirigami.PromptDialog {
        id: renameEntryDialog
        property int entryId: -1
        property string error: ""
        function ask(entry) {
            entryId = entry.id;
            error = "";
            labelField.text = entry.label;
            open();
            labelField.forceActiveFocus();
            labelField.selectAll();
        }
        function save() {
            if (!page.backend.busy && labelField.text.trim().length > 0) {
                error = "";
                page.backend.renameEntry(entryId, labelField.text);
            }
        }
        title: qsTr("Rename entry")
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Save")
                icon.name: "document-save"
                enabled: !page.backend.busy && labelField.text.trim().length > 0
                onTriggered: renameEntryDialog.save()
            }
        ]
        ColumnLayout {
            QQC2.TextField {
                id: labelField
                Layout.fillWidth: true
                maximumLength: 64
                onAccepted: renameEntryDialog.save()
            }
            Kirigami.InlineMessage {
                Layout.fillWidth: true
                visible: renameEntryDialog.error.length > 0
                type: Kirigami.MessageType.Error
                text: renameEntryDialog.error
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
                        opacity: 0.7
                        font: Kirigami.Theme.smallFont
                    }
                }
                // SSH keys: start the SSH agent with this key (issue #17).
                QQC2.ToolButton {
                    visible: item.modelData.kind === "ssh"
                    icon.name: "utilities-terminal"
                    text: qsTr("Load into the SSH agent")
                    display: QQC2.AbstractButton.IconOnly
                    enabled: !page.backend.busy
                    QQC2.ToolTip.text: qsTr("Load into the SSH agent - the vault is then locked for reading until you end the agent")
                    QQC2.ToolTip.visible: hovered
                    onClicked: page.backend.agentStart(item.modelData.id)
                }
                QQC2.ToolButton {
                    icon.name: "edit-rename"
                    text: qsTr("Rename")
                    display: QQC2.AbstractButton.IconOnly
                    enabled: !page.backend.busy
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: renameEntryDialog.ask(item.modelData)
                }
                // Copy without showing; cleared from the clipboard after 15 s.
                // Not for seeds and SSH keys (the agent is the way for those).
                QQC2.ToolButton {
                    visible: item.modelData.kind !== "bip39" && item.modelData.kind !== "ssh"
                    icon.name: "edit-copy"
                    text: qsTr("Copy to the clipboard (cleared after 15 s)")
                    display: QQC2.AbstractButton.IconOnly
                    enabled: !page.backend.busy
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: page.backend.copySecret(item.modelData.id)
                }
                QQC2.ToolButton {
                    icon.name: "view-visible"
                    text: qsTr("Show")
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: page.askReveal(item.modelData)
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
            onClicked: page.askReveal(item.modelData)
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



    RevealDialog { id: revealDialog; backend: page.backend }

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
