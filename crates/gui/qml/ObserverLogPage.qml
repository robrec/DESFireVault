// SPDX-License-Identifier: GPL-3.0-or-later
// Log of possible onlookers: when a screen recorder, screen sharing, remote
// access or a keystroke reader appeared and went away, and which program.
// New events count as unseen until marked (the window shows the number).
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

Kirigami.ScrollablePage {
    id: page
    required property var backend
    title: qsTr("Onlooker log")

    readonly property var events: JSON.parse(backend.observerLogJson)

    function when(e) {
        const fmt = Locale.ShortFormat;
        const start = new Date(e.start * 1000);
        if (e.end === null) return qsTr("since %1 – still going on").arg(start.toLocaleString(Qt.locale(), fmt));
        const end = new Date(e.end * 1000);
        const sameDay = start.toDateString() === end.toDateString();
        return qsTr("%1 to %2")
            .arg(start.toLocaleString(Qt.locale(), fmt))
            .arg(sameDay ? end.toLocaleTimeString(Qt.locale(), fmt) : end.toLocaleString(Qt.locale(), fmt));
    }

    actions: [
        Kirigami.Action {
            text: qsTr("Mark all as seen")
            icon.name: "checkmark"
            enabled: page.backend.observerUnseen > 0
            onTriggered: page.backend.markObserverSeen(-1)
        },
        Kirigami.Action {
            text: qsTr("Clear log")
            icon.name: "edit-clear-history"
            enabled: page.events.some(e => e.end !== null)
            onTriggered: clearDialog.open()
        }
    ]

    Kirigami.PromptDialog {
        id: clearDialog
        title: qsTr("Clear the onlooker log?")
        subtitle: qsTr("All past events are deleted. Ones still going on stay.")
        standardButtons: Kirigami.Dialog.Ok | Kirigami.Dialog.Cancel
        onAccepted: page.backend.clearObserverLog()
    }

    ListView {
        id: list
        model: page.events
        spacing: Kirigami.Units.smallSpacing

        Kirigami.PlaceholderMessage {
            anchors.centerIn: parent
            width: parent.width - Kirigami.Units.gridUnit * 4
            visible: list.count === 0
            icon.name: "view-visible"
            text: qsTr("Nothing logged")
            explanation: qsTr("When a screen recorder, screen sharing, remote access or a program reading the keyboard shows up while DESFireVault runs, it is listed here with the time.")
        }

        delegate: QQC2.ItemDelegate {
            id: row
            required property var modelData
            width: ListView.view.width
            highlighted: !modelData.seen
            contentItem: RowLayout {
                spacing: Kirigami.Units.largeSpacing
                Kirigami.Icon {
                    source: row.modelData.level >= 3 ? "dialog-error" : "dialog-warning"
                    color: row.modelData.level >= 3 ? Kirigami.Theme.negativeTextColor : Kirigami.Theme.neutralTextColor
                    implicitWidth: Kirigami.Units.iconSizes.medium
                    implicitHeight: implicitWidth
                }
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0
                    QQC2.Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        text: row.modelData.text
                        font.bold: !row.modelData.seen
                    }
                    QQC2.Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        opacity: 0.7
                        font: Kirigami.Theme.smallFont
                        text: page.when(row.modelData) + (row.modelData.seen ? "" : " · " + qsTr("new"))
                    }
                }
                QQC2.ToolButton {
                    visible: !row.modelData.seen
                    icon.name: "checkmark"
                    text: qsTr("Seen")
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.text: text
                    onClicked: page.backend.markObserverSeen(row.modelData.index)
                }
            }
        }
    }
}
