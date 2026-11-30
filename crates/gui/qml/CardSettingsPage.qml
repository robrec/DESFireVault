// SPDX-License-Identifier: GPL-3.0-or-later
// Card-level opt-ins. Everything here changes the whole card, not only the
// vault. A card whose PICC master key was changed is locked: its settings
// are shown greyed out until the user unlocks them with the current key
// (kept by the worker for this card only, until the card goes away or the
// page closes). A card with the factory key type is open; its actions use
// the factory key only after the user confirms them - never on their own.
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami
import org.kde.kirigamiaddons.formcard as FormCard

FormCard.FormCardPage {
    id: page
    required property var backend
    title: qsTr("Card settings")

    property var info: null
    readonly property var settings: info ? info.settings : null
    // The card hides its settings (directory listing off): only the PICC
    // master key reads them. Nothing is guessed until then.
    readonly property bool hidden: info !== null && info.settingsHidden === true && settings === null
    readonly property bool unlocked: info !== null && info.unlocked === true
    // Factory key type and not refused yet: open without unlocking.
    property bool factoryRefused: false
    readonly property bool factoryOpen: !unlocked && settings !== null && settings.factoryKeyType && !factoryRefused
    readonly property bool editable: unlocked || factoryOpen
    // DES factory key of a new card: 16 zero bytes (NXP data sheet).
    readonly property string factoryKey: "00000000000000000000000000000000"
    // Key for an action: empty = the unlocked key (kept by the worker).
    function actionKey() { return unlocked ? "" : factoryKey; }

    readonly property bool changed: settings !== null
        && (hideDir.checked !== !settings.freeDirectory || freeCreate.checked !== settings.freeCreate)

    function showSettings() {
        hideDir.checked = settings ? !settings.freeDirectory : hidden;
        freeCreate.checked = settings ? settings.freeCreate : false;
    }

    Component.onCompleted: backend.requestCardInfo()
    Component.onDestruction: backend.piccLock()

    Connections {
        target: page.backend
        function onCardInfoReady(json) {
            page.info = JSON.parse(json);
            page.showSettings();
        }
        function onFinished(op, ok, message) {
            if (op === "piccUnlock") {
                if (ok) {
                    page.factoryRefused = false;
                    unlockDialog.close();
                } else {
                    unlockDialog.error = message;
                }
            } else if (op === "picc") {
                // The factory key did not fit: the card's key was changed
                // after all (e.g. a DES key) - unlock with it.
                if (!ok && page.factoryOpen && message === qsTr("Wrong PICC master key.")) page.factoryRefused = true;
                confirmDialog.close();
                keyDialog.close();
                page.backend.requestCardInfo();
            }
        }
        function onCardUidChanged() {
            page.factoryRefused = false;
            page.info = null;
            page.backend.requestCardInfo();
        }
    }

    // --- Card and lock state ------------------------------------------------
    FormCard.FormSectionText {
        text: qsTr("These settings affect the whole card, not only the vault. You alone keep the PICC master key – DESFireVault does not store it and cannot recover it.")
    }

    FormCard.FormCard {
        FormCard.FormTextDelegate {
            text: page.info ? "MIFARE DESFire " + page.info.generation : qsTr("Card")
            description: qsTr("UID %1").arg(page.backend.cardUid)
            leading: Kirigami.Icon { source: "media-flash"; implicitWidth: Kirigami.Units.iconSizes.medium; implicitHeight: implicitWidth }
        }
        FormCard.FormDelegateSeparator {}
        FormCard.FormTextDelegate {
            text: qsTr("PICC master key")
            leading: Kirigami.Icon { source: "dialog-password"; implicitWidth: Kirigami.Units.iconSizes.medium; implicitHeight: implicitWidth }
            description: !page.settings ? (page.hidden ? qsTr("Changed – the card does not tell its type while it hides its settings.") : qsTr("Unknown"))
                : page.settings.factoryKeyType ? qsTr("%1 – factory type, publicly known (16 zero bytes) if never changed.").arg(page.settings.keyType)
                : qsTr("%1 – changed.").arg(page.settings.keyType)
        }
        FormCard.FormDelegateSeparator {}
        FormCard.FormTextDelegate {
            id: lockRow
            text: page.unlocked ? qsTr("Unlocked") : page.factoryOpen ? qsTr("Open") : qsTr("Locked")
            description: page.unlocked ? qsTr("With your PICC master key, for this card until it is taken away or you leave this page.")
                : page.factoryOpen ? qsTr("Factory key type: a change uses the factory key once you confirm it.")
                : page.hidden ? qsTr("The card hides its settings. Unlock them with the current PICC master key to see and change them.")
                : qsTr("Unlock with the current PICC master key to change the settings.")
            leading: Kirigami.Icon {
                source: page.editable ? "object-unlocked" : "object-locked"
                color: page.editable ? Kirigami.Theme.positiveTextColor : Kirigami.Theme.neutralTextColor
                implicitWidth: Kirigami.Units.iconSizes.medium
                implicitHeight: implicitWidth
            }
            trailing: QQC2.Button {
                visible: !page.factoryOpen && page.info !== null
                text: page.unlocked ? qsTr("Lock") : qsTr("Unlock …")
                icon.name: page.unlocked ? "object-locked" : "object-unlocked"
                enabled: !page.backend.busy
                onClicked: {
                    if (page.unlocked) {
                        page.backend.piccLock();
                        page.backend.requestCardInfo();
                    } else {
                        unlockDialog.openIt();
                    }
                }
            }
        }
    }

    // --- Directory and applications -----------------------------------------
    FormCard.FormHeader { title: qsTr("Directory and applications") }
    FormCard.FormCard {
        enabled: page.editable
        FormCard.FormTextDelegate {
            visible: page.hidden && !page.editable
            text: qsTr("Hidden by the card")
            description: qsTr("Unlock to see the current values.")
            leading: Kirigami.Icon { source: "view-hidden"; implicitWidth: Kirigami.Units.iconSizes.smallMedium; implicitHeight: implicitWidth }
        }
        FormCard.FormDelegateSeparator { visible: page.hidden && !page.editable }
        FormCard.FormSwitchDelegate {
            id: hideDir
            text: qsTr("Hide the application list")
            description: qsTr("Nobody without the PICC key can see which applications – e.g. a vault – are on the card. Other tools that list applications need the key too.")
        }
        FormCard.FormDelegateSeparator {}
        FormCard.FormSwitchDelegate {
            id: freeCreate
            text: qsTr("Other programs may create applications")
            description: page.hidden && !page.editable ? qsTr("Current value hidden by the card – unlock to see it.")
                : qsTr("On: the card stays usable for other applications without sharing your PICC key. Off: anything new – also a vault – needs the key.")
        }
        FormCard.FormDelegateSeparator {}
        FormCard.FormButtonDelegate {
            text: qsTr("Apply changes …")
            icon.name: "dialog-ok-apply"
            enabled: page.changed && page.settings.changeable && !page.backend.busy
            description: page.settings && !page.settings.changeable ? qsTr("The card settings are frozen.") : ""
            onClicked: confirmDialog.openFor("settings")
        }
    }

    // --- PICC master key ----------------------------------------------------
    FormCard.FormHeader { title: qsTr("PICC master key") }
    FormCard.FormCard {
        enabled: page.editable
        FormCard.FormButtonDelegate {
            text: qsTr("Change PICC master key …")
            icon.name: "document-edit-sign"
            enabled: (!page.settings || page.settings.keyChangeable) && !page.backend.busy
            description: qsTr("Nobody without it can format the card or delete applications. If you lose it, the card can never be reset – on an implant that is permanent.")
            onClicked: keyDialog.openIt()
        }
    }

    // --- Irreversible -------------------------------------------------------
    FormCard.FormHeader { title: qsTr("Erase and irreversible") }
    FormCard.FormCard {
        enabled: page.editable
        FormCard.FormButtonDelegate {
            text: qsTr("Format card …")
            icon.name: "edit-delete"
            enabled: !page.backend.busy
            description: qsTr("Deletes ALL applications, including any vault, and frees the memory. The PICC master key and the settings stay.")
            onClicked: confirmDialog.openFor("format")
        }
        FormCard.FormDelegateSeparator {}
        FormCard.FormButtonDelegate {
            text: qsTr("Switch to random UID …")
            icon.name: "dialog-warning"
            enabled: page.info !== null && !page.info.randomUid && !page.backend.busy
            description: page.info && page.info.randomUid ? qsTr("This card already uses random UIDs.")
                : qsTr("The card can no longer be tracked by its UID – nor recognised by door locks and other systems that know it. CANNOT BE UNDONE.")
            onClicked: confirmDialog.openFor("randomUid")
        }
    }

    // --- Current key, as password or hex ------------------------------------
    component KeyInput: ColumnLayout {
        id: keyInput
        property alias text: field.text
        property alias isPassword: passwordMode.checked
        // The key as hex; empty if a password is too short.
        function hex() {
            return isPassword ? page.backend.piccKeyFromPassword(field.text) : field.text.replace(/\s/g, "");
        }
        readonly property bool ok: isPassword ? field.text.length >= 12 : /^([0-9A-Fa-f]{16}|[0-9A-Fa-f]{32})$/.test(field.text.replace(/\s/g, ""))
        function reset() { field.text = ""; passwordMode.checked = true; field.forceActiveFocus(); }
        spacing: Kirigami.Units.smallSpacing
        RowLayout {
            QQC2.RadioButton { id: passwordMode; text: qsTr("Password"); checked: true }
            QQC2.RadioButton { text: qsTr("Hex key") }
        }
        Kirigami.PasswordField {
            id: field
            Layout.fillWidth: true
            placeholderText: keyInput.isPassword ? qsTr("Current PICC password") : qsTr("Current PICC master key (16 or 32 hex digits)")
            font.family: keyInput.isPassword ? Kirigami.Theme.defaultFont.family : "monospace"
        }
    }

    // --- Unlock ---------------------------------------------------------------
    Kirigami.Dialog {
        id: unlockDialog
        property string error: ""
        title: qsTr("Unlock card settings")
        standardButtons: Kirigami.Dialog.Cancel
        padding: Kirigami.Units.largeSpacing
        preferredWidth: Kirigami.Units.gridUnit * 24

        function openIt() {
            error = "";
            open();
            unlockKey.reset();
        }
        onClosed: unlockKey.text = ""

        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Unlock")
                icon.name: "object-unlocked"
                enabled: unlockKey.ok && !page.backend.busy
                onTriggered: {
                    unlockDialog.error = "";
                    // Keys from a password: Argon2id in Rust (about a second).
                    const k = unlockKey.hex();
                    if (k.length === 0) {
                        unlockDialog.error = qsTr("A PICC password needs at least 12 characters.");
                        return;
                    }
                    page.backend.piccUnlock(k);
                }
            }
        ]

        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: qsTr("Current PICC master key of card %1. The card checks it; DESFireVault keeps it only while this page is open and the card stays on the reader.").arg(page.backend.cardUid)
            }
            KeyInput { id: unlockKey; Layout.fillWidth: true }
            Kirigami.InlineMessage {
                Layout.fillWidth: true
                visible: unlockDialog.error.length > 0
                type: Kirigami.MessageType.Error
                text: unlockDialog.error
            }
        }
    }

    // --- Confirm: settings, format, random UID ------------------------------
    Kirigami.Dialog {
        id: confirmDialog
        property string action: ""
        readonly property string word: action === "randomUid" ? "RANDOM-UID-FOREVER" : action === "format" ? "FORMAT" : ""
        title: action === "settings" ? qsTr("Change card settings")
            : action === "randomUid" ? qsTr("Random UID – permanent")
            : qsTr("Format card")
        standardButtons: Kirigami.Dialog.Cancel
        padding: Kirigami.Units.largeSpacing
        preferredWidth: Kirigami.Units.gridUnit * 24

        function openFor(a) {
            action = a;
            confirmWord.text = "";
            open();
            if (word.length > 0) confirmWord.forceActiveFocus();
        }

        customFooterActions: [
            Kirigami.Action {
                text: confirmDialog.action === "format" ? qsTr("Format") : qsTr("Do it")
                icon.name: "dialog-ok-apply"
                enabled: confirmWord.text.toUpperCase() === confirmDialog.word && !page.backend.busy
                onTriggered: {
                    const k = page.actionKey();
                    if (confirmDialog.action === "settings") page.backend.piccSettings(k, hideDir.checked, freeCreate.checked);
                    else if (confirmDialog.action === "randomUid") page.backend.piccRandomUid(k);
                    else page.backend.piccFormat(k);
                }
            }
        ]

        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: confirmDialog.action === "settings"
                    ? qsTr("Application list: %1. New applications: %2.")
                        .arg(hideDir.checked ? qsTr("hidden, only with the PICC key") : qsTr("visible to anyone"))
                        .arg(freeCreate.checked ? qsTr("anyone may create them") : qsTr("only with the PICC key"))
                    : confirmDialog.action === "randomUid"
                    ? qsTr("The card answers every reader with a new random ID from now on. Systems that know it by its UID no longer recognise it. Not even the PICC key or formatting can undo this.")
                    : qsTr("Deletes ALL applications on card %1, including any vault. Secrets stored only there are lost.").arg(page.backend.cardUid)
            }
            QQC2.Label {
                Layout.fillWidth: true
                visible: page.factoryOpen
                wrapMode: Text.WordWrap
                opacity: 0.7
                font: Kirigami.Theme.smallFont
                text: qsTr("Uses the factory key (16 zero bytes). The card is asked only now.")
            }
            QQC2.Label {
                Layout.fillWidth: true
                visible: confirmDialog.word.length > 0
                wrapMode: Text.WordWrap
                text: qsTr("To confirm, type %1:").arg("<b>" + confirmDialog.word + "</b>")
                textFormat: Text.StyledText
            }
            QQC2.TextField {
                id: confirmWord
                visible: confirmDialog.word.length > 0
                Layout.fillWidth: true
                placeholderText: confirmDialog.word
            }
        }
    }

    // --- Change the PICC master key -----------------------------------------
    Kirigami.Dialog {
        id: keyDialog
        property string newKey: ""
        title: qsTr("Change PICC master key")
        standardButtons: Kirigami.Dialog.Cancel
        padding: Kirigami.Units.largeSpacing
        preferredWidth: Kirigami.Units.gridUnit * 26

        function openIt() {
            newKey = "";
            fromPassword.checked = true;
            newPassword.text = "";
            newPassword2.text = "";
            ownKey.text = "";
            ownKey2.text = "";
            typeBack.text = "";
            confirmChange.text = "";
            open();
            newPassword.forceActiveFocus();
        }
        onClosed: {
            newKey = "";
            newPassword.text = "";
            newPassword2.text = "";
            ownKey.text = "";
            ownKey2.text = "";
            typeBack.text = "";
        }

        readonly property bool keyOk: generated.checked ? (newKey.length === 32 && typeBack.text.replace(/\s/g, "").toUpperCase() === newKey)
            : fromPassword.checked ? (newPassword.text.length >= 12 && newPassword.text === newPassword2.text)
            : (/^[0-9A-Fa-f]{32}$/.test(ownKey.text.replace(/\s/g, "")) && ownKey.text === ownKey2.text)

        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Change key")
                icon.name: "dialog-ok-apply"
                enabled: keyDialog.keyOk && confirmChange.text.toUpperCase() === "CHANGE" && !page.backend.busy
                onTriggered: {
                    const next = fromPassword.checked ? page.backend.piccKeyFromPassword(newPassword.text)
                        : generated.checked ? keyDialog.newKey
                        : ownKey.text.replace(/\s/g, "").toUpperCase();
                    if (next.length === 0) {
                        applicationWindow().showBanner(qsTr("A PICC password needs at least 12 characters."), false);
                        return;
                    }
                    page.backend.piccChangeKey(page.actionKey(), next);
                }
            }
        ]

        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: qsTr("The new key is AES-128. It is not derived from your vault password, so a forgotten password does not also lock the card. Write it down and keep it apart from the card.")
            }
            QQC2.Label {
                Layout.fillWidth: true
                visible: page.factoryOpen
                wrapMode: Text.WordWrap
                opacity: 0.7
                font: Kirigami.Theme.smallFont
                text: qsTr("Uses the factory key (16 zero bytes). The card is asked only now.")
            }
            QQC2.ButtonGroup { id: newMode }
            QQC2.RadioButton {
                id: fromPassword
                QQC2.ButtonGroup.group: newMode
                text: qsTr("Derive the key from a password (recommended)")
                checked: true
            }
            QQC2.RadioButton {
                id: generated
                QQC2.ButtonGroup.group: newMode
                text: qsTr("Generate a random AES key")
                onToggled: if (checked && keyDialog.newKey.length === 0) keyDialog.newKey = page.backend.generatePiccKey()
            }
            QQC2.RadioButton { id: own; QQC2.ButtonGroup.group: newMode; text: qsTr("Enter my own AES key (hex)") }

            QQC2.Label {
                visible: fromPassword.checked
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                opacity: 0.7
                font: Kirigami.Theme.smallFont
                text: qsTr("Easier to remember than hex. The key is derived with Argon2id as described in DESIGN.md, so other tools can do the same. Someone who records a card authentication can try passwords offline - use a long passphrase, at least 12 characters, better 4 or more random words.")
            }
            Kirigami.PasswordField {
                id: newPassword
                visible: fromPassword.checked
                Layout.fillWidth: true
                placeholderText: qsTr("New PICC password (at least 12 characters)")
            }
            Kirigami.PasswordField {
                id: newPassword2
                visible: fromPassword.checked
                Layout.fillWidth: true
                placeholderText: qsTr("Repeat")
            }

            QQC2.Label {
                visible: generated.checked && keyDialog.newKey.length > 0
                Layout.alignment: Qt.AlignHCenter
                text: keyDialog.newKey.replace(/(.{4})/g, "$1 ").trim()
                font.family: "monospace"
                font.pointSize: Kirigami.Theme.defaultFont.pointSize * 1.2
                textFormat: Text.PlainText
            }
            QQC2.Label {
                visible: generated.checked && keyDialog.newKey.length > 0
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: qsTr("Write this key down now – it is shown only here.")
                color: Kirigami.Theme.neutralTextColor
            }
            Kirigami.PasswordField {
                id: typeBack
                visible: generated.checked && keyDialog.newKey.length > 0
                Layout.fillWidth: true
                placeholderText: qsTr("Type the new key back from your note")
                font.family: "monospace"
            }

            Kirigami.PasswordField {
                id: ownKey
                visible: own.checked
                Layout.fillWidth: true
                placeholderText: qsTr("New AES key (32 hex digits)")
                font.family: "monospace"
            }
            Kirigami.PasswordField {
                id: ownKey2
                visible: own.checked
                Layout.fillWidth: true
                placeholderText: qsTr("Repeat")
                font.family: "monospace"
            }

            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: qsTr("To confirm, type %1:").arg("<b>CHANGE</b>")
                textFormat: Text.StyledText
            }
            QQC2.TextField {
                id: confirmChange
                Layout.fillWidth: true
                placeholderText: "CHANGE"
            }
        }
    }
}
