// SPDX-License-Identifier: GPL-3.0-or-later
// Card-level opt-ins. Everything here changes the whole card, not only the
// vault; each option explains advantages, disadvantages and consequences
// and needs the current PICC master key plus a confirmation word.
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

Kirigami.ScrollablePage {
    id: page
    required property var backend
    title: qsTr("Card settings")

    property var info: null
    readonly property var settings: info ? info.settings : null

    Component.onCompleted: backend.requestCardInfo()

    Connections {
        target: page.backend
        function onCardInfoReady(json) {
            page.info = JSON.parse(json);
            hideDir.checked = page.settings ? !page.settings.freeDirectory : false;
            freeCreate.checked = page.settings ? page.settings.freeCreate : true;
        }
        function onFinished(op, ok, message) {
            if (op === "picc") {
                piccDialog.close();
                page.backend.requestCardInfo();
            }
        }
    }

    // One reusable dialog: current PICC key + confirmation word, then `run`.
    component ExplainBox: ColumnLayout {
        property string advantage
        property string disadvantage
        property string consequence
        Layout.fillWidth: true
        spacing: Kirigami.Units.smallSpacing
        QQC2.Label { Layout.fillWidth: true; wrapMode: Text.WordWrap; visible: text.length > 0; text: advantage.length ? "👍 " + advantage : "" }
        QQC2.Label { Layout.fillWidth: true; wrapMode: Text.WordWrap; visible: text.length > 0; text: disadvantage.length ? "👎 " + disadvantage : "" }
        QQC2.Label { Layout.fillWidth: true; wrapMode: Text.WordWrap; visible: text.length > 0; text: consequence.length ? "⚠ " + consequence : ""; color: Kirigami.Theme.neutralTextColor }
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing * 2

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            visible: true
            type: Kirigami.MessageType.Information
            text: qsTr("These settings affect the whole card %1, not only the vault. They are all off unless you switch them on. You alone are responsible for the PICC master key – DESFireVault does not store it and cannot recover it.").arg(page.backend.cardUid)
        }

        // --- PICC master key ---------------------------------------------
        Kirigami.Heading { level: 2; text: qsTr("PICC master key") }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: !page.settings ? qsTr("Current key: unknown")
                : page.settings.factoryKeyType ? qsTr("Current key: %1 – the factory type. On a card never changed it is publicly known (16 zero bytes).").arg(page.settings.keyType)
                : qsTr("Current key: %1 – changed by you.").arg(page.settings.keyType)
        }
        ExplainBox {
            advantage: qsTr("Nobody without your key can format the card or delete applications – including your vault – through the card level. Reading the vault still needs your vault password or key either way.")
            disadvantage: qsTr("If you lose this key, the card can never be formatted or reset again. On a card that is annoying, on an implant it is permanent.")
            consequence: qsTr("The key is not derived from your vault password, so a forgotten password does not also lock the card. Write it down and keep it apart from the card.")
        }
        QQC2.Button {
            text: qsTr("Change PICC master key …")
            icon.name: "document-edit-sign"
            enabled: !page.settings || page.settings.keyChangeable
            onClicked: piccDialog.openFor("changeKey")
        }

        // --- Directory & app creation ----------------------------------------
        Kirigami.Heading { level: 2; text: qsTr("Directory and applications") }
        QQC2.CheckBox {
            id: hideDir
            text: qsTr("Hide the application list (only with the PICC key)")
        }
        ExplainBox {
            advantage: qsTr("Hidden: nobody with a reader can see which applications – e.g. that a vault – are on the card.")
            disadvantage: qsTr("Other tools that list applications then need your PICC key.")
            consequence: ""
        }
        QQC2.CheckBox {
            id: freeCreate
            text: qsTr("Other programs may create their own applications")
        }
        ExplainBox {
            advantage: qsTr("On: the card or implant stays usable for other applications without sharing your PICC key. Deleting an application always needs its own key or yours.")
            disadvantage: qsTr("Off: anything new on the card needs your PICC key – also setting up a vault here.")
            consequence: ""
        }
        QQC2.Button {
            text: qsTr("Apply …")
            icon.name: "dialog-ok-apply"
            enabled: page.settings !== null && page.settings.changeable
                && (hideDir.checked !== !page.settings.freeDirectory || freeCreate.checked !== page.settings.freeCreate)
            onClicked: piccDialog.openFor("settings")
        }

        // --- Random UID -----------------------------------------------------
        Kirigami.Heading { level: 2; text: qsTr("Random UID") }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: page.info && page.info.randomUid ? qsTr("This card already uses random UIDs.") : qsTr("This card has a fixed UID: %1").arg(page.backend.cardUid)
        }
        ExplainBox {
            advantage: qsTr("The card answers every reader with a new random ID and can no longer be recognised or tracked by its UID.")
            disadvantage: qsTr("Systems that identify you by the UID – many door locks, time clocks, phone shortcuts – no longer recognise the card or implant.")
            consequence: qsTr("CANNOT BE UNDONE – not by the PICC key, not by formatting.")
        }
        QQC2.Button {
            text: qsTr("Switch to random UID permanently …")
            icon.name: "dialog-warning"
            enabled: page.info !== null && !page.info.randomUid
            onClicked: piccDialog.openFor("randomUid")
        }

        // --- Format ---------------------------------------------------------
        Kirigami.Heading { level: 2; text: qsTr("Format card") }
        ExplainBox {
            advantage: qsTr("Frees the whole memory again (memory of deleted applications only comes back this way).")
            disadvantage: qsTr("Deletes ALL applications on the card, including any vault. Secrets stored only there are lost.")
            consequence: qsTr("The PICC master key and the settings above stay as they are.")
        }
        QQC2.Button {
            text: qsTr("Format card …")
            icon.name: "edit-delete"
            onClicked: piccDialog.openFor("format")
        }
    }

    // --- The confirmation dialog --------------------------------------------
    Kirigami.Dialog {
        id: piccDialog
        property string action: ""
        property string newKey: ""
        readonly property string word: action === "randomUid" ? "RANDOM-UID-FOREVER" : action === "format" ? "FORMAT" : "CHANGE"
        title: action === "changeKey" ? qsTr("Change PICC master key")
            : action === "settings" ? qsTr("Change card settings")
            : action === "randomUid" ? qsTr("Random UID – permanent")
            : qsTr("Format card")
        standardButtons: Kirigami.Dialog.Cancel
        padding: Kirigami.Units.largeSpacing
        preferredWidth: Kirigami.Units.gridUnit * 26

        function openFor(a) {
            action = a;
            newKey = "";
            currentKey.text = "";
            // Factory key type: the factory key is preselected (and shown);
            // otherwise a password - hex keys are the exception.
            if (page.settings && page.settings.factoryKeyType) currentFactory.checked = true;
            else currentPassword.checked = true;
            ownKey.text = "";
            ownKey2.text = "";
            newPassword.text = "";
            newPassword2.text = "";
            typeBack.text = "";
            confirmWord.text = "";
            fromPassword.checked = true;
            open();
            if (!currentFactory.checked) currentKey.forceActiveFocus();
        }

        onClosed: {
            newKey = "";
            currentKey.text = "";
            ownKey.text = "";
            ownKey2.text = "";
            newPassword.text = "";
            newPassword2.text = "";
            typeBack.text = "";
        }

        readonly property string chosenKey: generated.checked ? newKey : ownKey.text.replace(/\s/g, "").toUpperCase()
        readonly property bool keyOk: action !== "changeKey" || (
            generated.checked ? (newKey.length === 32 && typeBack.text.replace(/\s/g, "").toUpperCase() === newKey)
            : fromPassword.checked ? (newPassword.text.length >= 12 && newPassword.text === newPassword2.text)
            : (/^[0-9A-Fa-f]{32}$/.test(ownKey.text.replace(/\s/g, "")) && ownKey.text === ownKey2.text))
        // DES factory key of a new card: 16 zero bytes (NXP data sheet).
        readonly property string factoryKey: "00000000000000000000000000000000"
        readonly property bool currentOk: currentFactory.checked ? true
            : currentPassword.checked ? currentKey.text.length >= 12
            : currentKey.text.replace(/\s/g, "").length >= 16
        readonly property bool ready: currentOk && keyOk && confirmWord.text.toUpperCase() === word

        customFooterActions: [
            Kirigami.Action {
                text: piccDialog.action === "format" ? qsTr("Format") : qsTr("Do it")
                icon.name: "dialog-ok-apply"
                enabled: piccDialog.ready && !page.backend.busy
                onTriggered: {
                    // Keys from a password: Argon2id in Rust (about a second each).
                    const cur = currentFactory.checked ? piccDialog.factoryKey
                        : currentPassword.checked ? page.backend.piccKeyFromPassword(currentKey.text)
                        : currentKey.text.replace(/\s/g, "");
                    // A new key only when changing the key (the other actions
                    // have none - checking it made formatting fail).
                    const next = piccDialog.action !== "changeKey" ? ""
                        : fromPassword.checked ? page.backend.piccKeyFromPassword(newPassword.text)
                        : piccDialog.chosenKey;
                    if (cur.length === 0 || (piccDialog.action === "changeKey" && next.length === 0)) {
                        applicationWindow().showBanner(qsTr("A PICC password needs at least 12 characters."), false);
                        return;
                    }
                    if (piccDialog.action === "changeKey") page.backend.piccChangeKey(cur, next);
                    else if (piccDialog.action === "settings") page.backend.piccSettings(cur, hideDir.checked, freeCreate.checked);
                    else if (piccDialog.action === "randomUid") page.backend.piccRandomUid(cur);
                    else page.backend.piccFormat(cur);
                }
            }
        ]

        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing

            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: qsTr("Current PICC master key of the card:")
            }
            QQC2.ButtonGroup { id: currentMode }
            QQC2.RadioButton {
                id: currentFactory
                QQC2.ButtonGroup.group: currentMode
                visible: page.settings !== null && page.settings.factoryKeyType
                text: qsTr("Factory key (16 zero bytes, as delivered)")
            }
            QQC2.RadioButton {
                id: currentPassword
                QQC2.ButtonGroup.group: currentMode
                text: qsTr("Password")
            }
            QQC2.RadioButton {
                id: currentHex
                QQC2.ButtonGroup.group: currentMode
                text: qsTr("Hex key")
            }
            QQC2.Label {
                Layout.fillWidth: true
                visible: currentFactory.checked
                wrapMode: Text.WordWrap
                font.family: "monospace"
                text: piccDialog.factoryKey.replace(/(.{4})/g, "$1 ").trim()
            }
            QQC2.Label {
                Layout.fillWidth: true
                visible: currentFactory.checked
                wrapMode: Text.WordWrap
                opacity: 0.7
                font: Kirigami.Theme.smallFont
                text: qsTr("A card in factory state has a DES key of 16 zero bytes (NXP data sheet). If the key was changed, choose password or hex key. The card is only asked once you confirm.")
            }
            Kirigami.PasswordField {
                id: currentKey
                visible: !currentFactory.checked
                Layout.fillWidth: true
                placeholderText: currentPassword.checked ? qsTr("Current PICC password")
                    : page.settings && !page.settings.factoryKeyType ? qsTr("Current PICC master key (32 hex digits)") : qsTr("Current PICC master key (16 or 32 hex digits)")
                font.family: currentPassword.checked ? Kirigami.Theme.defaultFont.family : "monospace"
            }

            // New key (change key only)
            ColumnLayout {
                visible: piccDialog.action === "changeKey"
                Layout.fillWidth: true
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
                    onToggled: if (checked && piccDialog.newKey.length === 0) piccDialog.newKey = page.backend.generatePiccKey()
                }
                QQC2.RadioButton { id: own; QQC2.ButtonGroup.group: newMode; text: qsTr("Enter my own AES key (hex)") }
                QQC2.Button {
                    visible: generated.checked && piccDialog.newKey.length === 0
                    text: qsTr("Generate key")
                    onClicked: piccDialog.newKey = page.backend.generatePiccKey()
                }
                QQC2.Label {
                    visible: generated.checked && piccDialog.newKey.length > 0
                    Layout.alignment: Qt.AlignHCenter
                    text: piccDialog.newKey.replace(/(.{4})/g, "$1 ").trim()
                    font.family: "monospace"
                    font.pointSize: Kirigami.Theme.defaultFont.pointSize * 1.2
                    textFormat: Text.PlainText
                }
                QQC2.Label {
                    visible: generated.checked && piccDialog.newKey.length > 0
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: qsTr("Write this key down now – it is shown only here.")
                    color: Kirigami.Theme.neutralTextColor
                }
                Kirigami.PasswordField {
                    id: typeBack
                    visible: generated.checked && piccDialog.newKey.length > 0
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
                    visible: fromPassword.checked
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    color: Kirigami.Theme.neutralTextColor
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
            }

            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: qsTr("To confirm, type %1:").arg("<b>" + piccDialog.word + "</b>")
                textFormat: Text.StyledText
            }
            QQC2.TextField {
                id: confirmWord
                Layout.fillWidth: true
                placeholderText: piccDialog.word
            }
        }
    }
}
