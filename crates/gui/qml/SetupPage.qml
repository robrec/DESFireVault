// SPDX-License-Identifier: GPL-3.0-or-later
// Empty card: create a vault. Choose the ways to unlock it.
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

Kirigami.ScrollablePage {
    id: page
    required property var backend
    title: qsTr("New vault")

    property string recoveryShown: ""
    property int recoveryGroup: 1
    property bool recoveryConfirmed: false
    property bool needPin: false

    readonly property bool passwordOk: !usePassword.checked
        || (password.text.length >= 8 && password.text === password2.text)
    readonly property int methodCount: (usePassword.checked ? 1 : 0) + (useKey.checked ? 1 : 0) + (useRecovery.checked ? 1 : 0)
    readonly property bool anyMethod: methodCount > 0
    readonly property bool ready: anyMethod && passwordOk
        && (!twoFactor.checked || methodCount >= 2)
        && (!useRecovery.checked || recoveryConfirmed)
        && (!useKey.checked || backend.fidoKeyPresent)

    Connections {
        target: page.backend
        function onFinished(op, ok, message) {
            if (op !== "create") return;
            if (message === "pinRequired") {
                page.needPin = true;
                pinField.forceActiveFocus();
            }
        }
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            visible: page.backend.securityNotes.length > 0
            type: Kirigami.MessageType.Warning
            text: page.backend.securityNotes
        }

        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: qsTr("%1 %2 - %3. Choose how this vault will be opened. Using more than one way protects you against losing one.")
                .arg(page.backend.cardKind).arg(page.backend.cardUid).arg(page.backend.capacity)
        }

        Kirigami.FormLayout {
            Layout.fillWidth: true

            QQC2.CheckBox {
                id: useKey
                Kirigami.FormData.label: qsTr("Security key:")
                text: qsTr("FIDO2 key on USB (e.g. YubiKey)")
                checked: page.backend.fidoKeyPresent
            }
            QQC2.Label {
                visible: useKey.checked && !page.backend.fidoKeyPresent
                text: qsTr("Plug in the security key.")
                color: Kirigami.Theme.negativeTextColor
            }
            QQC2.CheckBox {
                id: pinOnUnlock
                visible: useKey.checked
                text: qsTr("Also ask for the key's PIN on every unlock")
            }
            Kirigami.PasswordField {
                id: pinField
                visible: useKey.checked && (page.needPin || pinOnUnlock.checked)
                Kirigami.FormData.label: qsTr("Key PIN:")
                placeholderText: qsTr("Needed once to register the key")
            }

            Kirigami.Separator { Kirigami.FormData.isSection: true }

            QQC2.CheckBox {
                id: usePassword
                Kirigami.FormData.label: qsTr("Password:")
                text: qsTr("Open with a password")
                checked: !page.backend.fidoKeyPresent
            }
            Kirigami.PasswordField {
                id: password
                visible: usePassword.checked
                placeholderText: qsTr("At least 8 characters, 12 or more recommended")
            }
            Kirigami.PasswordField {
                id: password2
                visible: usePassword.checked
                placeholderText: qsTr("Repeat")
            }
            QQC2.Label {
                visible: usePassword.checked && password.text.length > 0 && !page.passwordOk
                color: Kirigami.Theme.negativeTextColor
                text: password.text.length < 8 ? qsTr("Too short") : qsTr("Not the same")
            }
            QQC2.Label {
                visible: usePassword.checked && password.text.length >= 8 && password.text.length < 12
                Layout.maximumWidth: Kirigami.Units.gridUnit * 16
                wrapMode: Text.WordWrap
                color: Kirigami.Theme.neutralTextColor
                text: qsTr("Weak: short passwords can be guessed by someone who has the card. Use 12 characters or more, or combine it with a second method (two-factor).")
            }

            Kirigami.Separator { Kirigami.FormData.isSection: true }

            QQC2.CheckBox {
                id: useRecovery
                Kirigami.FormData.label: qsTr("Recovery key:")
                text: qsTr("Create a recovery key (recommended)")
                checked: true
                onToggled: page.recoveryConfirmed = false
            }
            QQC2.Button {
                visible: useRecovery.checked && !page.recoveryConfirmed
                text: qsTr("Show recovery key …")
                icon.name: "view-visible"
                onClicked: {
                    if (page.recoveryShown.length === 0) {
                        page.recoveryShown = page.backend.prepareRecovery();
                        page.recoveryGroup = 1 + Math.floor(Math.random() * 9);
                    }
                    recoveryDialog.open();
                }
            }
            QQC2.Label {
                visible: useRecovery.checked && page.recoveryConfirmed
                text: qsTr("✓ Recovery key written down and checked")
                color: Kirigami.Theme.positiveTextColor
            }

            Kirigami.Separator { Kirigami.FormData.isSection: true }

            QQC2.CheckBox {
                id: twoFactor
                Kirigami.FormData.label: qsTr("Two-factor:")
                text: qsTr("Require two of these methods to open")
                enabled: page.methodCount >= 2
                checked: false
                onEnabledChanged: if (!enabled) checked = false
            }
            QQC2.Label {
                Layout.maximumWidth: Kirigami.Units.gridUnit * 16
                wrapMode: Text.WordWrap
                opacity: 0.7
                font: Kirigami.Theme.smallFont
                text: page.methodCount < 2
                    ? qsTr("Choose at least two methods above to use two-factor.")
                    : qsTr("Any two open the vault, e.g. password + key, or recovery key + password. One alone is not enough - not even the recovery key.")
            }
        }

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            visible: useKey.checked && !usePassword.checked && !useRecovery.checked && !twoFactor.checked
            type: Kirigami.MessageType.Warning
            text: qsTr("With only a security key, losing or resetting it loses the vault. Add a password or a recovery key.")
        }

        QQC2.Button {
            Layout.alignment: Qt.AlignHCenter
            text: qsTr("Create vault on this card")
            icon.name: "document-encrypt"
            enabled: page.ready && !page.backend.busy
            onClicked: page.backend.createVault(
                usePassword.checked ? password.text : "",
                useKey.checked, pinOnUnlock.checked, twoFactor.checked,
                useRecovery.checked, pinField.text)
        }
    }

    Kirigami.Dialog {
        id: recoveryDialog
        title: qsTr("Your recovery key")
        standardButtons: Kirigami.Dialog.NoButton
        padding: Kirigami.Units.largeSpacing
        preferredWidth: Kirigami.Units.gridUnit * 24

        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: qsTr("Write it down on paper now. It is shown only here. Whoever has it can open the vault - keep it apart from the card.")
            }
            QQC2.Label {
                Layout.alignment: Qt.AlignHCenter
                text: page.recoveryShown
                font.family: "monospace"
                font.pointSize: Kirigami.Theme.defaultFont.pointSize * 1.3
                textFormat: Text.PlainText
            }
            QQC2.TextField {
                id: groupField
                Layout.fillWidth: true
                placeholderText: qsTr("Check: type group %1 of the key").arg(page.recoveryGroup)
                onAccepted: checkButton.clicked()
            }
            QQC2.Label {
                id: groupError
                visible: false
                color: Kirigami.Theme.negativeTextColor
                text: qsTr("That is not group %1.").arg(page.recoveryGroup)
            }
            QQC2.Button {
                id: checkButton
                Layout.alignment: Qt.AlignRight
                text: qsTr("I wrote it down")
                onClicked: {
                    if (page.backend.checkRecoveryGroup(page.recoveryGroup, groupField.text)) {
                        page.recoveryConfirmed = true;
                        groupField.text = "";
                        recoveryDialog.close();
                    } else {
                        groupError.visible = true;
                    }
                }
            }
        }
    }
}
