// SPDX-License-Identifier: GPL-3.0-or-later
// Shows one secret for a limited time, then forgets it.
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

Kirigami.Dialog {
    id: dialog
    title: qsTr("Secret")
    standardButtons: Kirigami.Dialog.Close
    customFooterActions: [
        Kirigami.Action {
            visible: dialog.kind !== "bip39" && dialog.kind !== "ssh" && dialog.backend !== null
            text: qsTr("Copy (15 s)")
            icon.name: "edit-copy"
            onTriggered: {
                dialog.backend.copySecret(dialog.entryId);
                dialog.close();
            }
        }
    ]
    padding: Kirigami.Units.largeSpacing
    preferredWidth: Kirigami.Units.gridUnit * 26

    readonly property int showSeconds: 30
    property var backend: null
    property int entryId: -1
    property string kind: ""
    property string secret: ""
    property var words: []
    property int left: showSeconds

    function show(id, k, text) {
        entryId = id;
        kind = k;
        secret = text;
        words = k === "bip39" ? text.split(" ") : [];
        left = showSeconds;
        countdown.restart();
        open();
    }

    // Drop the plaintext as soon as the dialog closes.
    onClosed: {
        countdown.stop();
        secret = "";
        words = [];
    }

    Timer {
        id: countdown
        interval: 1000
        repeat: true
        onTriggered: {
            dialog.left -= 1;
            if (dialog.left <= 0) {
                dialog.close();
            }
        }
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            visible: true
            type: Kirigami.MessageType.Information
            text: qsTr("Make sure nobody is watching your screen. Hides in %1 s.").arg(dialog.left)
                + " " + qsTr("DESFireVault warns about screen sharing, recorders and keyloggers it can see - not about everything.")
        }

        // BIP39: numbered word grid
        GridLayout {
            visible: dialog.kind === "bip39"
            columns: 3
            columnSpacing: Kirigami.Units.largeSpacing * 2
            Repeater {
                model: dialog.words
                QQC2.Label {
                    required property int index
                    required property string modelData
                    text: (index + 1) + ". " + modelData
                    font.family: "monospace"
                    font.pointSize: Kirigami.Theme.defaultFont.pointSize * 1.15
                }
            }
        }

        // Anything else: plain text
        QQC2.TextArea {
            visible: dialog.kind !== "bip39"
            Layout.fillWidth: true
            Layout.preferredHeight: dialog.kind === "ssh" ? Kirigami.Units.gridUnit * 14 : implicitHeight
            readOnly: true
            text: dialog.secret
            font.family: "monospace"
            wrapMode: TextEdit.WrapAnywhere
            textFormat: TextEdit.PlainText
        }
    }
}
