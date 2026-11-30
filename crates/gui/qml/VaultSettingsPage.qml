// SPDX-License-Identifier: GPL-3.0-or-later
// Unlocked vault: manage the ways to open it (key slots) and wipe it.
// Only the vault changes here, never the card level (see Card settings).
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtCore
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
    // Keys registered in advance (issue #30): [{name, pin}].
    property var registered: JSON.parse(backend.registeredKeysJson())
    function refreshRegistered() { registered = JSON.parse(backend.registeredKeysJson()); }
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
                keyPinDialog.error = ok ? "" : message;
                if (ok) {
                    keyPinDialog.close();
                    keyPinField.text = "";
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
            } else if (op === "registerKey") {
                if (message === "pinRequired") {
                    regDialog.needPin = true;
                    regPin.forceActiveFocus();
                    return;
                }
                regDialog.error = ok ? "" : message;
                if (ok) {
                    regDialog.close();
                    page.refreshRegistered();
                }
            } else if (op === "clone") {
                cloneDialog.error = ok ? "" : message;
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
                    visible: slotRow.modelData.kind === "fido2"
                    icon.name: slotRow.modelData.pin ? "auth-sim-locked" : "auth-sim"
                    text: slotRow.modelData.pin ? qsTr("Stop asking for the PIN …") : qsTr("Ask for the PIN on every unlock …")
                    display: QQC2.AbstractButton.IconOnly
                    enabled: !page.backend.busy
                    QQC2.ToolTip.text: (slotRow.modelData.pin ? qsTr("This key asks for its PIN on every unlock.") : qsTr("This key opens the vault with a touch."))
                        + " " + text
                    QQC2.ToolTip.visible: hovered
                    onClicked: keyPinDialog.ask(slotRow.modelData)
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

        // --- Keys registered in advance (issue #30) ----------------------------
        Kirigami.Heading { level: 2; text: qsTr("Security keys registered in advance") }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: qsTr("A backup key kept elsewhere (deposit box, family, friends) can be registered once and then added to vaults without fetching it. Only public data is saved on this computer.")
        }
        Repeater {
            model: page.registered
            delegate: RowLayout {
                required property var modelData
                Layout.fillWidth: true
                Kirigami.Icon { source: "auth-sim"; implicitWidth: Kirigami.Units.iconSizes.smallMedium; implicitHeight: implicitWidth }
                QQC2.Label {
                    Layout.fillWidth: true
                    elide: Text.ElideRight
                    text: modelData.name + (modelData.pin ? "  · " + qsTr("PIN on every unlock") : "")
                }
                QQC2.Button {
                    text: qsTr("Add to this vault")
                    icon.name: "list-add"
                    enabled: !page.backend.busy
                    onClicked: page.backend.addRegistered(modelData.name)
                }
            }
        }
        QQC2.Label {
            visible: page.registered.length === 0
            opacity: 0.7
            text: qsTr("No key registered yet.")
        }
        QQC2.Button {
            text: qsTr("Register a key for later …")
            icon.name: "auth-sim"
            onClicked: regDialog.ask()
        }

        // --- Clone ---------------------------------------------------------
        Kirigami.Heading { level: 2; text: qsTr("Copy to a second card") }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: qsTr("Makes an exact twin of this vault on another card: every unlock method, two-factor, entries, names and options. Every unlock method then opens both cards. Changes made later on one card do not reach the other.")
        }
        QQC2.Button {
            text: qsTr("Copy to a second card …")
            icon.name: "edit-copy"
            enabled: !page.backend.busy && page.backend.cardPresent
            onClicked: cloneDialog.ask()
        }

        // --- Backup --------------------------------------------------------
        Kirigami.Heading { level: 2; text: qsTr("Backup file") }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: qsTr("Saves the vault as a file, encrypted exactly as on the card: it opens only with the vault's unlock methods. Later it can be put onto a new, empty card (card setup: \"Restore from a backup\"). Keep it apart from the card - whoever has it can try to guess the password.")
        }
        QQC2.Button {
            text: qsTr("Save backup to a file …")
            icon.name: "document-save-as"
            enabled: !page.backend.busy
            onClicked: backupFileDialog.open()
        }
        FileDialog {
            id: backupFileDialog
            title: qsTr("Save the vault backup")
            fileMode: FileDialog.SaveFile
            defaultSuffix: "dfvbak"
            nameFilters: [qsTr("DESFireVault backup (*.dfvbak)")]
            currentFolder: StandardPaths.writableLocation(StandardPaths.DocumentsLocation)
            onAccepted: page.backend.exportBackup(selectedFile.toString())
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

    // Copy the vault to a second card (issue #15).
    Kirigami.Dialog {
        id: cloneDialog
        property string error: ""
        readonly property string step: page.backend.cloneStep
        readonly property var target: page.backend.cloneTargetJson.length > 0 ? JSON.parse(page.backend.cloneTargetJson) : null
        readonly property var source: page.backend.cloneSourceJson.length > 0 ? JSON.parse(page.backend.cloneSourceJson) : null
        readonly property bool needTargetKey: source !== null && source.copyPicc
        function ask() {
            error = "";
            copyPicc.checked = false;
            sourceKey.text = "";
            targetKey.text = "";
            // PICC keys are passwords by default, hex is the exception; a new
            // card of the factory key type gets the factory key preselected
            // (used only when "Copy now" is pressed, never tried on its own).
            sourceIsPassword.checked = true;
            targetIsPassword.checked = true;
            targetFactory.checked = true;
            randomUid.checked = false;
            open();
        }
        function keyHex(field, isPassword) {
            return isPassword.checked ? page.backend.piccKeyFromPassword(field.text) : field.text.replace(/\s/g, "");
        }
        // DES factory key of a new card: 16 zero bytes (NXP data sheet).
        readonly property string factoryKey: "00000000000000000000000000000000"
        function targetKeyHex() {
            return targetFactory.visible && targetFactory.checked ? factoryKey : keyHex(targetKey, targetIsPassword);
        }
        function targetText() {
            const t = cloneDialog.target;
            if (!t) return qsTr("Take the original away and put the new card on the reader.");
            switch (t.state) {
            case "original": return qsTr("This is the original card - put the new card on the reader.");
            case "notDesfire": return qsTr("This is not a DESFire card.");
            case "notEmpty": return qsTr("This card is not empty (%1 application(s)). To avoid overwriting anything by mistake, only empty cards are taken: wipe it with DESFireVault first (wipe vault or format card), or take a fresh card.").arg(t.applications);
            case "hidden": return qsTr("This card hides its contents, so what is on it is unknown. Format it with DESFireVault first, or take a fresh card.");
            case "tooSmall": return qsTr("Too little memory on this card: %1 bytes free, the vault needs %2.").arg(t.free).arg(t.needed);
            case "ready": return qsTr("Ready: %1, empty, %2 bytes free.").arg(t.kind).arg(t.free);
            default: return "";
            }
        }
        title: qsTr("Copy to a second card")
        preferredWidth: Kirigami.Units.gridUnit * 26
        padding: Kirigami.Units.largeSpacing
        closePolicy: QQC2.Popup.NoAutoClose
        onRejected: page.backend.cloneFinish()
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                visible: cloneDialog.step === ""
                text: qsTr("Next")
                icon.name: "go-next"
                enabled: !page.backend.busy && (!copyPicc.checked || cloneDialog.keyHex(sourceKey, sourceIsPassword).length >= 32)
                onTriggered: {
                    cloneDialog.error = "";
                    page.backend.cloneStart(copyPicc.checked ? cloneDialog.keyHex(sourceKey, sourceIsPassword) : "");
                }
            },
            Kirigami.Action {
                visible: cloneDialog.step === "waitTarget"
                text: qsTr("Copy now")
                icon.name: "edit-copy"
                enabled: !page.backend.busy && cloneDialog.target !== null && cloneDialog.target.state === "ready"
                    && (!cloneDialog.needTargetKey || cloneDialog.targetKeyHex().length >= 16)
                onTriggered: {
                    cloneDialog.error = "";
                    page.backend.cloneRun(cloneDialog.needTargetKey ? cloneDialog.targetKeyHex() : "", randomUid.checked);
                }
            },
            Kirigami.Action {
                visible: cloneDialog.step === "done"
                text: qsTr("Done")
                icon.name: "dialog-ok"
                onTriggered: {
                    page.backend.cloneFinish();
                    cloneDialog.close();
                }
            }
        ]
        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing
            // Step 1: what is copied.
            ColumnLayout {
                visible: cloneDialog.step === ""
                spacing: Kirigami.Units.largeSpacing
                QQC2.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: qsTr("The original stays on the reader for now. Only an empty card is accepted as the new one (factory new or wiped with DESFireVault), so nothing else can be overwritten.")
                }
                QQC2.CheckBox {
                    id: copyPicc
                    Layout.fillWidth: true
                    text: qsTr("Also copy the card protection (PICC master key and card settings)")
                }
                Kirigami.PasswordField {
                    id: sourceKey
                    visible: copyPicc.checked
                    Layout.fillWidth: true
                    placeholderText: sourceIsPassword.checked ? qsTr("Password of the original's PICC master key") : qsTr("PICC master key of the original (32 hex digits)")
                }
                QQC2.CheckBox {
                    id: sourceIsPassword
                    visible: copyPicc.checked
                    text: qsTr("The original's key was derived from a password")
                }
            }
            // Step 2: the new card.
            ColumnLayout {
                visible: cloneDialog.step === "waitTarget"
                spacing: Kirigami.Units.largeSpacing
                QQC2.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    font.bold: true
                    color: cloneDialog.target && cloneDialog.target.state === "ready" ? Kirigami.Theme.positiveTextColor
                        : cloneDialog.target && cloneDialog.target.state !== "original" ? Kirigami.Theme.negativeTextColor
                        : Kirigami.Theme.textColor
                    text: cloneDialog.targetText()
                }
                readonly property bool askTargetKey: cloneDialog.needTargetKey && cloneDialog.target !== null && cloneDialog.target.state === "ready"
                QQC2.CheckBox {
                    id: targetFactory
                    visible: parent.askTargetKey && cloneDialog.target.factoryKeyType
                    Layout.fillWidth: true
                    text: qsTr("Factory key (16 zero bytes, as delivered)")
                }
                QQC2.Label {
                    visible: targetFactory.visible
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    opacity: 0.8
                    text: qsTr("A card in factory state has a DES key of 16 zero bytes (NXP data sheet). If the key was changed, choose password or hex key. The card is only asked once you confirm.")
                }
                Kirigami.PasswordField {
                    id: targetKey
                    visible: parent.askTargetKey && !(targetFactory.visible && targetFactory.checked)
                    Layout.fillWidth: true
                    placeholderText: targetIsPassword.checked ? qsTr("Password of the new card's PICC master key") : qsTr("Current PICC master key of the new card (hex)")
                }
                QQC2.CheckBox {
                    id: targetIsPassword
                    visible: targetKey.visible
                    text: qsTr("The new card's key was derived from a password")
                }
                QQC2.CheckBox {
                    id: randomUid
                    visible: parent.askTargetKey && cloneDialog.source && cloneDialog.source.randomUid
                    Layout.fillWidth: true
                    text: qsTr("Switch the random UID on, like on the original (permanent, cannot be undone)")
                }
            }
            // Step 3: done.
            QQC2.Label {
                visible: cloneDialog.step === "done"
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: qsTr("The copy is ready. Keep it somewhere safe, apart from the original. Put the original back on the reader now - with another card on it, the vault locks.")
            }
            Kirigami.InlineMessage {
                Layout.fillWidth: true
                visible: cloneDialog.error.length > 0
                type: Kirigami.MessageType.Error
                text: cloneDialog.error
            }
        }
    }

    // "PIN on every unlock" for a security key, afterwards (issue #14).
    Kirigami.PromptDialog {
        id: keyPinDialog
        property var target: null
        property string error: ""
        readonly property bool turnOn: target ? !target.pin : true
        function ask(slot) {
            target = slot;
            error = "";
            keyPinField.text = "";
            open();
            if (turnOn) keyPinField.forceActiveFocus();
        }
        function save() {
            if (page.backend.busy || (turnOn && keyPinField.text.length < 4)) return;
            error = "";
            page.backend.setKeyPin(target.index, turnOn, turnOn ? keyPinField.text : "");
        }
        title: turnOn ? qsTr("Ask for the PIN on every unlock") : qsTr("Stop asking for the PIN")
        subtitle: (turnOn
            ? qsTr("Afterwards \"%1\" opens the vault only with its PIN and a touch. Someone who takes the key cannot use it without the PIN.")
            : qsTr("Afterwards \"%1\" opens the vault with a touch alone, without its PIN."))
            .arg(target ? target.title : "")
            + "\n\n" + qsTr("Plug in this key (only this one). It is asked once now - touch it when it blinks.")
        standardButtons: Kirigami.Dialog.Cancel
        preferredWidth: Kirigami.Units.gridUnit * 24
        customFooterActions: [
            Kirigami.Action {
                text: keyPinDialog.turnOn ? qsTr("Switch the PIN on") : qsTr("Switch the PIN off")
                icon.name: "auth-sim-locked"
                enabled: !page.backend.busy && page.backend.fidoKeyPresent
                    && (!keyPinDialog.turnOn || keyPinField.text.length >= 4)
                onTriggered: keyPinDialog.save()
            }
        ]
        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing
            Kirigami.PasswordField {
                id: keyPinField
                visible: keyPinDialog.turnOn
                Layout.fillWidth: true
                placeholderText: qsTr("Key PIN")
                onAccepted: keyPinDialog.save()
            }
            QQC2.Label {
                visible: !page.backend.fidoKeyPresent
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: Kirigami.Theme.neutralTextColor
                text: qsTr("Plug in a security key first.")
            }
            Kirigami.InlineMessage {
                Layout.fillWidth: true
                visible: keyPinDialog.error.length > 0
                type: Kirigami.MessageType.Error
                text: keyPinDialog.error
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

    // Register the plugged-in key in advance.
    Kirigami.Dialog {
        id: regDialog
        property bool needPin: false
        property string error: ""
        title: qsTr("Register a key for later")
        standardButtons: Kirigami.Dialog.Cancel
        padding: Kirigami.Units.largeSpacing
        preferredWidth: Kirigami.Units.gridUnit * 26

        function ask() {
            needPin = false;
            error = "";
            regName.text = "";
            regPin.text = "";
            regPinOnUnlock.checked = false;
            open();
            regName.forceActiveFocus();
        }
        onClosed: regPin.text = ""

        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Register")
                icon.name: "auth-sim"
                enabled: page.backend.fidoKeyPresent && !page.backend.busy && regName.text.trim().length > 0
                    && (!(regDialog.needPin || regPinOnUnlock.checked) || regPin.text.length >= 4)
                onTriggered: {
                    regDialog.error = "";
                    page.backend.registerInAdvance(regName.text, regPinOnUnlock.checked, regPin.text);
                }
            }
        ]

        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: qsTr("Plug in only the key to register. It is asked three times (touch it when it blinks): to register, and to check it right away.")
            }
            QQC2.Label {
                visible: !page.backend.fidoKeyPresent
                text: qsTr("Plug in the security key.")
                color: Kirigami.Theme.negativeTextColor
            }
            QQC2.TextField {
                id: regName
                Layout.fillWidth: true
                maximumLength: 32
                placeholderText: qsTr("Name, e.g. \"YubiKey in the deposit box\"")
            }
            QQC2.CheckBox {
                id: regPinOnUnlock
                text: qsTr("Ask for the key's PIN on every unlock (fixed now, cannot be changed later)")
            }
            Kirigami.PasswordField {
                id: regPin
                visible: regDialog.needPin || regPinOnUnlock.checked
                Layout.fillWidth: true
                placeholderText: qsTr("Key PIN")
            }
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: Kirigami.Theme.neutralTextColor
                text: qsTr("Good to know: all vaults with this registered key share one secret of the key. Whoever captures it once (malware while unlocking) could open all of them, not only one. The key itself is still needed to get that secret. Vaults with it need DESFireVault 1.2.5 or newer.")
            }
            Kirigami.InlineMessage {
                Layout.fillWidth: true
                visible: regDialog.error.length > 0
                type: Kirigami.MessageType.Error
                text: regDialog.error
            }
        }
    }
}
