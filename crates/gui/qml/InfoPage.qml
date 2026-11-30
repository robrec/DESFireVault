// SPDX-License-Identifier: GPL-3.0-or-later
// Everything readable about the card on the reader: generation, features,
// memory, card-level settings, applications, NXP originality.
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

Kirigami.ScrollablePage {
    id: page
    required property var backend
    title: qsTr("Card information")

    property var info: null

    Component.onCompleted: backend.requestCardInfo()

    actions: [
        Kirigami.Action {
            text: qsTr("Refresh")
            icon.name: "view-refresh"
            onTriggered: page.backend.requestCardInfo()
        }
    ]

    Connections {
        target: page.backend
        function onCardInfoReady(json) {
            page.info = JSON.parse(json);
        }
        function onFinished(op, ok, message) {
            if (op === "picc") page.backend.requestCardInfo();
        }
    }

    function kib(bytes) {
        return bytes === null ? qsTr("unknown") : (bytes / 1024).toFixed(1) + " KiB";
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        Kirigami.PlaceholderMessage {
            Layout.fillWidth: true
            visible: page.info === null
            icon.name: "documentinfo"
            text: qsTr("Reading the card …")
        }

        // --- Card ------------------------------------------------------
        Kirigami.FormLayout {
            visible: page.info !== null
            Layout.fillWidth: true

            Kirigami.Separator { Kirigami.FormData.isSection: true; Kirigami.FormData.label: qsTr("Card") }
            QQC2.Label { Kirigami.FormData.label: qsTr("Type:"); text: page.info ? "MIFARE DESFire " + page.info.generation : "" }
            QQC2.Label {
                Kirigami.FormData.label: qsTr("UID:")
                text: page.info ? page.info.uid + (page.info.randomUid ? qsTr("  (random – changes on every tap)") : qsTr("  (fixed)")) : ""
                font.family: "monospace"
            }
            RowLayout {
                Kirigami.FormData.label: qsTr("Originality:")
                Kirigami.Icon {
                    source: !page.info ? "" : page.info.originality === "genuine" ? "security-high" : page.info.originality === "unverified" ? "security-low" : "dialog-question"
                    implicitWidth: Kirigami.Units.iconSizes.small
                    implicitHeight: implicitWidth
                }
                QQC2.Label { text: page.info ? page.info.originalityText : ""; wrapMode: Text.WordWrap }
            }
            QQC2.Label { Kirigami.FormData.label: qsTr("Hardware / software:"); text: page.info ? page.info.hw + " / " + page.info.sw : "" }
            QQC2.Label { Kirigami.FormData.label: qsTr("Certification:"); text: page.info ? page.info.certification : "" }
            QQC2.Label { Kirigami.FormData.label: qsTr("Produced:"); text: page.info ? qsTr("%1, batch %2").arg(page.info.production).arg(page.info.batch) : "" }

            Kirigami.Separator { Kirigami.FormData.isSection: true; Kirigami.FormData.label: qsTr("Memory") }
            QQC2.Label { Kirigami.FormData.label: qsTr("Total:"); text: page.info ? page.kib(page.info.storage) : "" }
            QQC2.Label {
                Kirigami.FormData.label: qsTr("Free:")
                text: page.info ? page.kib(page.info.free) + (page.info.free !== null && page.info.storage ? "  (" + Math.round(100 * page.info.free / page.info.storage) + " %)" : "") : ""
            }
            QQC2.ProgressBar {
                Kirigami.FormData.label: qsTr("Used:")
                Layout.preferredWidth: Kirigami.Units.gridUnit * 12
                from: 0
                to: page.info && page.info.storage ? page.info.storage : 1
                value: page.info && page.info.storage && page.info.free !== null ? page.info.storage - page.info.free : 0
            }
            QQC2.Label {
                Layout.maximumWidth: Kirigami.Units.gridUnit * 20
                wrapMode: Text.WordWrap
                opacity: 0.7
                font: Kirigami.Theme.smallFont
                text: qsTr("Memory of deleted applications only comes back with a format (card settings).")
            }

            Kirigami.Separator { Kirigami.FormData.isSection: true; Kirigami.FormData.label: qsTr("Card level") }
            QQC2.Label {
                Kirigami.FormData.label: qsTr("PICC master key:")
                text: !page.info || !page.info.settings ? qsTr("hidden") : page.info.settings.keyType + (page.info.settings.factoryKeyType ? qsTr("  (factory type – publicly known if never changed)") : "")
                wrapMode: Text.WordWrap
            }
            QQC2.Label { Kirigami.FormData.label: qsTr("Applications listable:"); text: page.info && page.info.settings ? (page.info.settings.freeDirectory ? qsTr("by anyone") : qsTr("only with the PICC key")) : qsTr("no") }
            QQC2.Label { Kirigami.FormData.label: qsTr("Free app creation:"); text: page.info && page.info.settings ? (page.info.settings.freeCreate ? qsTr("allowed") : qsTr("only with the PICC key")) : page.info && page.info.settingsHidden ? qsTr("hidden (needs the PICC key)") : "" }
            QQC2.Label { Kirigami.FormData.label: qsTr("Settings changeable:"); text: page.info && page.info.settings ? (page.info.settings.changeable ? qsTr("yes") : qsTr("no (frozen)")) : page.info && page.info.settingsHidden ? qsTr("hidden (needs the PICC key)") : "" }
            QQC2.Label {
                Kirigami.FormData.label: qsTr("Applications:")
                text: !page.info || page.info.applications === null ? qsTr("hidden (needs the PICC key)")
                    : page.info.applications.length === 0 ? qsTr("none")
                    : page.info.applications.map(a => a === "F0DF56" ? a + " (DESFireVault)" : a).join(", ")
                wrapMode: Text.WordWrap
                font.family: "monospace"
            }

            Kirigami.Separator { Kirigami.FormData.isSection: true; Kirigami.FormData.label: qsTr("Radio") }
            QQC2.Label { Kirigami.FormData.label: qsTr("Frame size (FSC):"); text: page.info && page.info.fsc ? page.info.fsc + " bytes" : "" }
            QQC2.Label { Kirigami.FormData.label: qsTr("ATS:"); text: page.info ? page.info.ats : ""; font.family: "monospace" }
        }

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            visible: page.info !== null && page.info.notes.length > 0
            type: Kirigami.MessageType.Warning
            text: page.info ? page.info.notes : ""
        }

        // --- Features ----------------------------------------------------
        Kirigami.Heading {
            visible: page.info !== null
            level: 3
            text: qsTr("Features of this card generation")
        }
        QQC2.Label {
            visible: page.info !== null
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            opacity: 0.7
            text: qsTr("✓ the card has it · ✗ not on this generation · \"used\" = DESFireVault makes use of it. The (i) button explains each feature.")
        }
        Repeater {
            model: page.info ? page.info.features : []
            RowLayout {
                required property var modelData
                Layout.fillWidth: true
                spacing: Kirigami.Units.largeSpacing
                Kirigami.Icon {
                    source: modelData.available ? "dialog-ok-apply" : "dialog-cancel"
                    color: modelData.available ? Kirigami.Theme.positiveTextColor : Kirigami.Theme.disabledTextColor
                    implicitWidth: Kirigami.Units.iconSizes.small
                    implicitHeight: implicitWidth
                }
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0
                    QQC2.Label {
                        Layout.fillWidth: true
                        text: modelData.name
                        opacity: modelData.available ? 1 : 0.5
                        wrapMode: Text.WordWrap
                    }
                    QQC2.Label {
                        Layout.fillWidth: true
                        text: modelData.note
                        opacity: 0.6
                        font: Kirigami.Theme.smallFont
                        wrapMode: Text.WordWrap
                    }
                }
                QQC2.ToolButton {
                    icon.name: "help-about"
                    text: qsTr("What is this?")
                    display: QQC2.AbstractButton.IconOnly
                    visible: modelData.detail.length > 0
                    checkable: true
                    QQC2.ToolTip.text: modelData.detail
                    QQC2.ToolTip.visible: hovered || checked
                    QQC2.ToolTip.delay: 300
                }
                Kirigami.Chip {
                    visible: modelData.used
                    text: qsTr("used")
                    closable: false
                    checkable: false
                }
            }
        }
    }
}
