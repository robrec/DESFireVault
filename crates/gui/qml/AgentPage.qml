// SPDX-License-Identifier: GPL-3.0-or-later
// SSH agent mode (issue #17): SSH keys of the vault are in the SSH agent and
// the vault is locked for reading - only the names of the SSH entries show,
// no secret. Ending the agent locks the vault.
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

Kirigami.ScrollablePage {
    id: page
    required property var backend
    title: qsTr("SSH agent")

    readonly property var keys: JSON.parse(backend.entriesJson).filter(e => e.kind === "ssh")

    actions: [
        Kirigami.Action {
            text: qsTr("End SSH agent and lock")
            icon.name: "lock"
            onTriggered: page.backend.agentStop()
        }
    ]

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing * 2

        RowLayout {
            spacing: Kirigami.Units.largeSpacing
            Kirigami.Icon {
                source: Qt.resolvedUrl("../icons/tray-agent.svg")
                implicitWidth: Kirigami.Units.iconSizes.huge
                implicitHeight: implicitWidth
            }
            ColumnLayout {
                Layout.fillWidth: true
                Kirigami.Heading {
                    Layout.fillWidth: true
                    level: 2
                    wrapMode: Text.WordWrap
                    text: page.backend.agentLoaded > 0
                        ? qsTr("SSH agent active - %1 key(s) in use").arg(page.backend.agentLoaded)
                        : qsTr("SSH agent active - waiting for the card")
                }
                QQC2.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: qsTr("The vault is locked for reading while its keys are in the agent: no secret can be shown, added or changed. Programs can sign with the keys (ssh, git), but not read them.")
                }
            }
        }

        QQC2.Label {
            Layout.fillWidth: true
            visible: !page.backend.cardPresent
            wrapMode: Text.WordWrap
            color: Kirigami.Theme.neutralTextColor
            text: qsTr("The card is not on the reader: the keys are out of the agent and come back with the card.")
        }

        Kirigami.Heading { level: 3; text: qsTr("SSH keys of this vault") }
        Repeater {
            model: page.keys
            RowLayout {
                id: keyRow
                required property var modelData
                Layout.fillWidth: true
                spacing: Kirigami.Units.largeSpacing
                Kirigami.Icon {
                    source: keyRow.modelData.inAgent ? "emblem-checked" : "application-x-pem-key"
                    implicitWidth: Kirigami.Units.iconSizes.smallMedium
                    implicitHeight: implicitWidth
                }
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0
                    QQC2.Label { Layout.fillWidth: true; text: keyRow.modelData.label; elide: Text.ElideRight }
                    QQC2.Label {
                        Layout.fillWidth: true
                        opacity: 0.7
                        font: Kirigami.Theme.smallFont
                        text: keyRow.modelData.inAgent ? qsTr("in the SSH agent")
                            : keyRow.modelData.agent ? qsTr("SSH agent: waiting for the card")
                            : qsTr("not in the SSH agent")
                    }
                }
                QQC2.Button {
                    text: keyRow.modelData.agent ? qsTr("Take out") : qsTr("Add to the agent")
                    icon.name: keyRow.modelData.agent ? "list-remove" : "list-add"
                    enabled: !page.backend.busy
                    onClicked: keyRow.modelData.agent ? page.backend.agentRemove(keyRow.modelData.id) : page.backend.agentAdd(keyRow.modelData.id)
                }
            }
        }

        QQC2.Button {
            Layout.alignment: Qt.AlignHCenter
            text: qsTr("End SSH agent and lock the vault")
            icon.name: "lock"
            enabled: !page.backend.busy
            onClicked: page.backend.agentStop()
        }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            opacity: 0.7
            text: qsTr("Ending the agent takes every key out and locks the vault; to read secrets again, unlock it. The vault also locks on a locked screen, with another card or by hand.")
        }
    }
}
