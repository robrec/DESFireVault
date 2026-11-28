// SPDX-License-Identifier: GPL-3.0-or-later
// Unlocked vault: manage the ways to open it (key slots) and wipe it.
// Only the vault changes here, never the card level (see Card settings).
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

Kirigami.ScrollablePage {
    id: page
    required property var backend
    title: qsTr("Vault settings")

    readonly property var slots: JSON.parse(backend.slotsJson)
    readonly property bool hasPassword: slots.some(s => s.kind === "password")
    readonly property bool hasRecovery: slots.some(s => s.kind === "recovery")
    readonly property bool hasLegacyKeyPassword: slots.some(s => s.kind === "fido2+password")
    readonly property bool hasKey: slots.some(s => s.kind === "fido2" || s.kind === "fido2+password")
    readonly property int keyCount: slots.filter(s => s.kind === "fido2" || s.kind === "fido2+password").length
    readonly property bool twoFactor: backend.twoFactor
    // Fewest methods the vault must keep.
    readonly property int minSlots: twoFactor ? 2 : 1

    // Recovery key being added: shown once, checked, then written.
    property string recoveryShown: ""
    property int recoveryGroup: 1
    property bool needPin: false
    // Unlock method the plugged-in key belongs to ("Which key is this?").
    property int identified: -1
    property bool identifyNeedsPin: false

    function iconFor(kind) {
        return kind === "password" ? "dialog-password"
            : kind === "recovery" ? "document-print"
            : "auth-sim";
    }

    // Would the vault still open without a security key after removing `index`?
    function leavesKeyOnly(index) {
        return !slots.some(s => s.index !== index && (s.kind === "password" || s.kind === "recovery"));
    }

    Connections {
        target: page.backend
        function onFinished(op, ok, message) {
            if (op === "slots") {
                if (message === "pinRequired") {
                    page.needPin = true;
                    keyPin.forceActiveFocus();
                    return;
                }
                // Errors stay visible inside the dialog that asked (the
                // banner at the top is hidden behind it).
                renameDialog.error = ok ? "" : message;
                pwDialog.error = ok ? "" : message;
                if (ok) {
                    keyName.text = "";
                    renameDialog.close();
                    pwDialog.close();
                    pwNew.text = "";
                    pwRepeat.text = "";
                    password.text = "";
                    password2.text = "";
                    keyPin.text = "";
                    page.needPin = false;
                    removeDialog.close();
                    tfDialog.close();
                }
            } else if (op === "recovery" && ok) {
                page.recoveryShown = "";
                recoveryDialog.close();
            } else if (op === "wipe") {
                wipeDialog.close();
            } else if (op === "identify") {
                if (message === "pinRequired") {
                    page.identifyNeedsPin = true;
                    identifyPin.forceActiveFocus();
                } else {
                    identifyPin.text = "";
                    page.identifyNeedsPin = false;
                    if (!ok) page.identified = -1;
                }
            }
        }
        function onKeyIdentified(index) {
            page.identified = index;
            identifiedTimer.restart();
        }
    }

    Timer {
        id: identifiedTimer
        interval: 8000
        onTriggered: page.identified = -1
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing * 2

        // --- Unlock methods ------------------------------------------------
        Kirigami.Heading { level: 2; text: qsTr("Unlock methods") }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            opacity: 0.7
            text: (page.twoFactor ? qsTr("Any two of these methods open the vault.") : qsTr("Each method opens the vault on its own."))
                + " " + qsTr("More than one protects you against losing one. The names you give are stored encrypted in the vault.")
        }
        Repeater {
            model: page.slots
            Rectangle {
                id: slotRow
                required property var modelData
                readonly property bool isIdentified: page.identified === modelData.index
                Layout.fillWidth: true
                implicitHeight: rowContent.implicitHeight + Kirigami.Units.smallSpacing * 2
                radius: Kirigami.Units.cornerRadius
                color: isIdentified ? Qt.rgba(Kirigami.Theme.highlightColor.r, Kirigami.Theme.highlightColor.g, Kirigami.Theme.highlightColor.b, 0.3) : "transparent"
                Behavior on color { ColorAnimation { duration: Kirigami.Units.longDuration } }
            RowLayout {
                id: rowContent
                anchors.fill: parent
                anchors.margins: Kirigami.Units.smallSpacing
                spacing: Kirigami.Units.largeSpacing
                Kirigami.Icon {
                    source: page.iconFor(slotRow.modelData.kind)
                    implicitWidth: Kirigami.Units.iconSizes.medium
                    implicitHeight: implicitWidth
                }
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0
                    QQC2.Label { Layout.fillWidth: true; text: slotRow.modelData.title }
                    QQC2.Label {
                        Layout.fillWidth: true
                        text: slotRow.modelData.detail
                        opacity: 0.6
                        font: Kirigami.Theme.smallFont
                        wrapMode: Text.WordWrap
                    }
                }
                QQC2.ToolButton {
                    visible: slotRow.modelData.kind === "password"
                    icon.name: "dialog-password"
                    text: qsTr("Change password …")
                    display: QQC2.AbstractButton.IconOnly
                    enabled: !page.backend.busy
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: pwDialog.ask()
                }
                QQC2.ToolButton {
                    icon.name: "edit-rename"
                    text: qsTr("Rename")
                    display: QQC2.AbstractButton.IconOnly
                    enabled: !page.backend.busy
                    QQC2.ToolTip.text: qsTr("Give this method a name, e.g. \"YubiKey blue\" or \"paper in the safe\"")
                    QQC2.ToolTip.visible: hovered
                    onClicked: renameDialog.ask(slotRow.modelData)
                }
                QQC2.ToolButton {
                    icon.name: "edit-delete-remove"
                    text: qsTr("Remove")
                    display: QQC2.AbstractButton.IconOnly
                    enabled: page.slots.length > page.minSlots && !page.backend.busy
                    QQC2.ToolTip.text: page.slots.length > page.minSlots ? qsTr("Remove this unlock method")
                        : page.twoFactor ? qsTr("A two-factor vault keeps at least two methods") : qsTr("The last unlock method cannot be removed")
                    QQC2.ToolTip.visible: hovered
                    onClicked: removeDialog.ask(slotRow.modelData)
                }
            }
            }
        }
        RowLayout {
            visible: page.hasKey
            QQC2.Button {
                text: qsTr("Which key is this?")
                icon.name: "help-whatsthis"
                enabled: page.backend.fidoKeyPresent && !page.backend.busy
                onClicked: page.backend.identifyKey(identifyPin.text)
                QQC2.ToolTip.text: page.backend.fidoKeyPresent ? qsTr("Plug in one key and touch it: its entry lights up.") : qsTr("Plug in a security key first.")
                QQC2.ToolTip.visible: hovered
            }
            Kirigami.PasswordField {
                id: identifyPin
                visible: page.identifyNeedsPin
                placeholderText: qsTr("Key PIN")
                onAccepted: page.backend.identifyKey(text)
            }
        }

        // --- Two-factor ----------------------------------------------------
        Kirigami.Heading { level: 2; text: qsTr("Two-factor") }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: page.twoFactor
                ? qsTr("✓ On: any two of the methods above are needed to open the vault, e.g. password + key or recovery key + password. One alone - even the recovery key - is not enough.")
                : qsTr("Off: each method above opens the vault on its own. With two-factor on, any two are needed - a stolen password or a lost key alone is then useless.")
        }
        QQC2.Button {
            text: page.twoFactor ? qsTr("Switch two-factor off …") : qsTr("Switch two-factor on …")
            icon.name: page.twoFactor ? "security-medium" : "security-high"
            enabled: !page.backend.busy && (page.twoFactor || page.slots.length >= 2)
            onClicked: tfDialog.ask(!page.twoFactor)
        }
        QQC2.Label {
            visible: !page.twoFactor && page.slots.length < 2
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            opacity: 0.7
            text: qsTr("Add a second method first (password, recovery key or another security key).")
        }

        // --- Password ------------------------------------------------------
        Kirigami.Heading { level: 2; text: page.hasPassword ? qsTr("Change password") : qsTr("Add a password") }
        Kirigami.PasswordField {
            id: password
            Layout.fillWidth: true
            placeholderText: qsTr("New password (at least 8 characters, 12 or more recommended)")
        }
        Kirigami.PasswordField {
            id: password2
            Layout.fillWidth: true
            placeholderText: qsTr("Repeat")
            onAccepted: if (pwButton.enabled) pwButton.clicked()
        }
        QQC2.Label {
            visible: password.text.length > 0 && (password.text.length < 8 || password.text !== password2.text)
            color: Kirigami.Theme.negativeTextColor
            text: password.text.length < 8 ? qsTr("Too short") : qsTr("Not the same")
        }
        QQC2.Label {
            Layout.fillWidth: true
            visible: password.text.length >= 8 && password.text.length < 12
            wrapMode: Text.WordWrap
            color: Kirigami.Theme.neutralTextColor
            text: page.twoFactor
                ? qsTr("Short password. With two-factor on it is only one of two methods, but 12 characters or more are still better.")
                : qsTr("Weak: short passwords can be guessed by someone who has the card. Use 12 characters or more, or switch two-factor on.")
        }
        QQC2.Label {
            Layout.fillWidth: true
            visible: page.hasLegacyKeyPassword
            wrapMode: Text.WordWrap
            color: Kirigami.Theme.neutralTextColor
            text: qsTr("Security keys set up as \"key and password\" keep the password they were registered with. To change that one, add the key again and remove the old entry.")
        }
        QQC2.Button {
            id: pwButton
            text: page.hasPassword ? qsTr("Change password") : qsTr("Add password")
            icon.name: "dialog-password"
            enabled: password.text.length >= 8 && password.text === password2.text && !page.backend.busy
            onClicked: page.backend.setPassword(password.text)
        }

        // --- Recovery key --------------------------------------------------
        Kirigami.Heading { level: 2; text: qsTr("Recovery key") }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: page.hasRecovery
                ? qsTr("✓ This vault has a recovery key. To replace it, remove it above and create a new one.")
                : qsTr("A 160-bit key you write down on paper. It opens the vault when the password is forgotten or the security key is lost.")
        }
        QQC2.Button {
            visible: !page.hasRecovery
            text: qsTr("Create recovery key …")
            icon.name: "view-visible"
            enabled: !page.backend.busy
            onClicked: {
                if (page.recoveryShown.length === 0) {
                    page.recoveryShown = page.backend.prepareRecovery();
                    page.recoveryGroup = 1 + Math.floor(Math.random() * 9);
                }
                groupField.text = "";
                groupError.visible = false;
                recoveryDialog.open();
            }
        }

        // --- Security key --------------------------------------------------
        Kirigami.Heading { level: 2; text: qsTr("Add a security key") }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: qsTr("Register another FIDO2 key, e.g. a backup key kept in a safe place. Plug in only the key to add. Nothing is stored on the key itself.")
        }
        QQC2.Label {
            visible: !page.backend.fidoKeyPresent
            text: qsTr("Plug in the security key.")
            color: Kirigami.Theme.negativeTextColor
        }
        QQC2.TextField {
            id: keyName
            Layout.fillWidth: true
            maximumLength: 32
            placeholderText: qsTr("Name, e.g. \"YubiKey blue\" or \"backup key in the safe\" (optional)")
        }
        QQC2.CheckBox {
            id: keyPinOnUnlock
            text: qsTr("Also ask for the key's PIN on every unlock")
        }
        Kirigami.PasswordField {
            id: keyPin
            visible: page.needPin || keyPinOnUnlock.checked
            Layout.fillWidth: true
            placeholderText: qsTr("Key PIN (needed once to register the key)")
        }
        QQC2.Button {
            text: qsTr("Register security key")
            icon.name: "auth-sim"
            enabled: page.backend.fidoKeyPresent && !page.backend.busy
                && (!(page.needPin || keyPinOnUnlock.checked) || keyPin.text.length >= 4)
            onClicked: page.backend.addFido2(keyPinOnUnlock.checked, keyPin.text, keyName.text)
        }

        // --- Network -------------------------------------------------------
        Kirigami.Heading { level: 2; text: qsTr("Network") }
        QQC2.Switch {
            id: offlineSwitch
            Layout.fillWidth: true
            text: qsTr("Disconnect the network while this vault is open")
            checked: page.backend.offlineMode
            enabled: !page.backend.busy
            // Show the stored state again until the worker confirms.
            onToggled: {
                page.backend.changeOfflineMode(checked);
                checked = Qt.binding(() => page.backend.offlineMode);
            }
        }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            opacity: 0.8
            text: qsTr("Stored in the vault on the card, so it applies on every computer. After the unlock, a window asks before anything is shown; when you continue, networking is switched off in NetworkManager (Wi-Fi, Ethernet, VPN, mobile) until you lock the vault. If it was off already, it stays off.")
        }

        // --- Wipe ----------------------------------------------------------
        Kirigami.Heading { level: 2; text: qsTr("Wipe vault") }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: qsTr("Overwrites the vault twice with zeros, destroys its keys and deletes it from the card. All entries are lost for good. The card's memory only comes back with a format (Card settings).")
        }
        QQC2.Button {
            text: qsTr("Wipe vault …")
            icon.name: "edit-delete"
            enabled: !page.backend.busy
            onClicked: {
                wipeWord.text = "";
                wipeDialog.open();
            }
        }
    }

    // --- Dialogs -------------------------------------------------------------
    Kirigami.PromptDialog {
        id: renameDialog
        property var target: null
        property string error: ""
        function ask(slot) {
            target = slot;
            error = "";
            nameField.text = slot.named ? slot.title : "";
            open();
            nameField.forceActiveFocus();
        }
        function save() {
            if (!page.backend.busy) {
                error = "";
                page.backend.renameSlot(target.index, nameField.text);
            }
        }
        title: qsTr("Name this unlock method")
        subtitle: renameDialog.target && renameDialog.target.kind === "password"
            ? qsTr("Only the name shown in the list changes, not the password. To change the password itself, use \"Change password …\".")
            : qsTr("Only the name shown in the list changes.")
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Save")
                icon.name: "document-save"
                enabled: !page.backend.busy
                onTriggered: renameDialog.save()
            }
        ]
        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing
            QQC2.TextField {
                id: nameField
                Layout.fillWidth: true
                maximumLength: 32
                placeholderText: qsTr("e.g. YubiKey blue (empty: no name)")
                onAccepted: renameDialog.save()
            }
            RowLayout {
                visible: page.backend.busy
                QQC2.BusyIndicator { running: parent.visible }
                QQC2.Label { text: qsTr("Saving on the card …") }
            }
            Kirigami.InlineMessage {
                Layout.fillWidth: true
                visible: renameDialog.error.length > 0
                type: Kirigami.MessageType.Error
                text: renameDialog.error
            }
        }
    }

    // Change the password, from the password's row.
    Kirigami.PromptDialog {
        id: pwDialog
        property string error: ""
        readonly property bool valid: pwNew.text.length >= 8 && pwNew.text === pwRepeat.text
        function ask() {
            error = "";
            pwNew.text = "";
            pwRepeat.text = "";
            open();
            pwNew.forceActiveFocus();
        }
        function save() {
            if (valid && !page.backend.busy) {
                error = "";
                page.backend.setPassword(pwNew.text);
            }
        }
        title: qsTr("Change password")
        subtitle: qsTr("The new password replaces the old one; the old one no longer opens the vault.")
        standardButtons: Kirigami.Dialog.Cancel
        preferredWidth: Kirigami.Units.gridUnit * 24
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Change password")
                icon.name: "dialog-password"
                enabled: pwDialog.valid && !page.backend.busy
                onTriggered: pwDialog.save()
            }
        ]
        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing
            Kirigami.PasswordField {
                id: pwNew
                Layout.fillWidth: true
                placeholderText: qsTr("New password (at least 8 characters, 12 or more recommended)")
            }
            Kirigami.PasswordField {
                id: pwRepeat
                Layout.fillWidth: true
                placeholderText: qsTr("Repeat")
                onAccepted: pwDialog.save()
            }
            QQC2.Label {
                visible: pwNew.text.length > 0 && (pwNew.text.length < 8 || pwNew.text !== pwRepeat.text)
                color: Kirigami.Theme.negativeTextColor
                text: pwNew.text.length < 8 ? qsTr("Too short") : qsTr("Not the same")
            }
            QQC2.Label {
                Layout.fillWidth: true
                visible: pwNew.text.length >= 8 && pwNew.text.length < 12
                wrapMode: Text.WordWrap
                color: Kirigami.Theme.neutralTextColor
                text: page.twoFactor
                    ? qsTr("Short password. With two-factor on it is only one of two methods, but 12 characters or more are still better.")
                    : qsTr("Weak: short passwords can be guessed by someone who has the card. Use 12 characters or more, or switch two-factor on.")
            }
            RowLayout {
                visible: page.backend.busy
                QQC2.BusyIndicator { running: parent.visible }
                QQC2.Label { text: qsTr("Saving on the card …") }
            }
            Kirigami.InlineMessage {
                Layout.fillWidth: true
                visible: pwDialog.error.length > 0
                type: Kirigami.MessageType.Error
                text: pwDialog.error
            }
        }
    }

    Kirigami.PromptDialog {
        id: removeDialog
        property var target: null
        function ask(slot) {
            target = slot;
            open();
        }
        title: qsTr("Remove %1?").arg(target ? target.title : "")
        subtitle: !target ? ""
            : page.leavesKeyOnly(target.index)
                ? qsTr("Afterwards only security keys open the vault. If they are lost or reset, the vault is lost. Make sure you can still open it with what remains.")
                : qsTr("It will no longer open the vault. Make sure you can still open it with the remaining methods.")
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Remove")
                icon.name: "edit-delete-remove"
                enabled: !page.backend.busy
                onTriggered: page.backend.removeSlot(removeDialog.target.index)
            }
        ]
    }

    // Switch two-factor on/off: confirmed with two methods; every method stays.
    Kirigami.Dialog {
        id: tfDialog
        property bool turnOn: true
        function ask(on) {
            turnOn = on;
            tfPassword.text = "";
            tfRecovery.text = "";
            tfPin.text = "";
            tfUseKey.checked = page.backend.fidoKeyPresent;
            open();
        }
        onClosed: {
            tfPassword.text = "";
            tfRecovery.text = "";
            tfPin.text = "";
        }
        readonly property bool givesKey: page.hasKey && tfUseKey.checked && page.backend.fidoKeyPresent
        readonly property int given: (tfPassword.text.length > 0 && page.hasPassword ? 1 : 0)
            + (tfRecovery.text.length > 0 ? 1 : 0) + (givesKey ? 1 : 0)
        title: turnOn ? qsTr("Switch two-factor on") : qsTr("Switch two-factor off")
        standardButtons: Kirigami.Dialog.Cancel
        padding: Kirigami.Units.largeSpacing
        preferredWidth: Kirigami.Units.gridUnit * 26
        customFooterActions: [
            Kirigami.Action {
                text: tfDialog.turnOn ? qsTr("Switch on") : qsTr("Switch off")
                icon.name: "dialog-ok-apply"
                enabled: !page.backend.busy && tfDialog.given >= 2
                onTriggered: page.backend.changeTwoFactor(tfDialog.turnOn, tfPassword.text, tfRecovery.text, tfDialog.givesKey, tfPin.text)
            }
        ]
        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: (tfDialog.turnOn
                    ? qsTr("Afterwards any two of your %1 unlock methods open the vault - one alone, even the recovery key, no longer does.")
                    : qsTr("Afterwards each of your %1 unlock methods opens the vault on its own.")).arg(page.slots.length)
                    + " " + qsTr("Confirm with two of them. All methods stay - also those you do not enter here.")
            }
            Kirigami.PasswordField {
                id: tfPassword
                visible: page.hasPassword || page.hasLegacyKeyPassword
                Layout.fillWidth: true
                placeholderText: qsTr("Vault password")
            }
            QQC2.TextField {
                id: tfRecovery
                visible: page.hasRecovery
                Layout.fillWidth: true
                placeholderText: qsTr("Recovery key XXXX-XXXX-…")
                font.family: "monospace"
                echoMode: TextInput.Password
            }
            QQC2.CheckBox {
                id: tfUseKey
                visible: page.hasKey
                enabled: page.backend.fidoKeyPresent
                text: page.backend.fidoKeyPresent ? qsTr("The plugged-in security key (touch it when it blinks)") : qsTr("Security key: plug it in to keep it")
            }
            Kirigami.PasswordField {
                id: tfPin
                visible: page.hasKey && page.needPin
                Layout.fillWidth: true
                placeholderText: qsTr("Security key PIN")
            }
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                opacity: 0.7
                font: Kirigami.Theme.smallFont
                text: qsTr("Methods set up with an older version and not used since may have to be entered once as well - the app will name them.")
            }
        }
    }

    Kirigami.Dialog {
        id: recoveryDialog
        title: qsTr("Your recovery key")
        standardButtons: Kirigami.Dialog.Cancel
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
                onAccepted: addRecoveryButton.clicked()
            }
            QQC2.Label {
                id: groupError
                visible: false
                color: Kirigami.Theme.negativeTextColor
                text: qsTr("That is not group %1.").arg(page.recoveryGroup)
            }
            QQC2.Button {
                id: addRecoveryButton
                Layout.alignment: Qt.AlignRight
                text: qsTr("I wrote it down - add it")
                icon.name: "document-encrypt"
                enabled: !page.backend.busy
                onClicked: {
                    if (page.backend.checkRecoveryGroup(page.recoveryGroup, groupField.text)) {
                        groupError.visible = false;
                        page.backend.addRecovery();
                    } else {
                        groupError.visible = true;
                    }
                }
            }
        }
    }

    Kirigami.Dialog {
        id: wipeDialog
        title: qsTr("Wipe the vault")
        standardButtons: Kirigami.Dialog.Cancel
        padding: Kirigami.Units.largeSpacing
        preferredWidth: Kirigami.Units.gridUnit * 24
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Wipe")
                icon.name: "edit-delete"
                enabled: wipeWord.text.toUpperCase() === "WIPE" && !page.backend.busy
                onTriggered: page.backend.wipe()
            }
        ]
        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: qsTr("All %1 entries of this vault are lost for good, unless you have them elsewhere.").arg(JSON.parse(page.backend.entriesJson).length)
            }
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: qsTr("To confirm, type %1:").arg("<b>WIPE</b>")
                textFormat: Text.StyledText
            }
            QQC2.TextField {
                id: wipeWord
                Layout.fillWidth: true
                placeholderText: "WIPE"
            }
        }
    }
}
