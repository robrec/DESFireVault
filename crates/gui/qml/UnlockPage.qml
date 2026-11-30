// SPDX-License-Identifier: GPL-3.0-or-later
// A vault is on the card: unlock it with key, password or recovery key -
// or, for a two-factor vault, with any two of them.
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

Kirigami.ScrollablePage {
    id: page
    required property var backend
    title: qsTr("Unlock vault")

    readonly property var methods: backend.unlockMethods.split(",")
    readonly property bool hasKey: methods.indexOf("fido2") >= 0 || methods.indexOf("fido2+password") >= 0
    readonly property bool hasPassword: methods.indexOf("password") >= 0
    readonly property bool hasRecovery: methods.indexOf("recovery") >= 0
    readonly property bool twoFactor: backend.twoFactor
    // From the public header: does every security key of this vault ask for
    // its PIN ("PIN on every unlock")? Then the PIN field is open from the
    // start. Otherwise it stays greyed out until the key asks for it - a
    // key can also demand its PIN by its own settings.
    readonly property var keySlots: JSON.parse(backend.slotsJson).filter(s => s.kind === "fido2" || s.kind === "fido2+password")
    readonly property bool pinAlways: keySlots.length > 0 && keySlots.every(s => s.pin)
    property bool needPin: false
    readonly property bool pinOpen: pinAlways || needPin
    property bool needSecondFactor: false
    property bool showRecovery: false

    // Two-factor: what the user is giving this time.
    readonly property bool givesKey: twoFactor && hasKey && useKey.checked && backend.fidoKeyPresent
    readonly property bool givesPassword: password.text.length > 0
    readonly property bool givesRecovery: recovery.text.length > 0
    readonly property int given: (givesKey ? 1 : 0) + (givesPassword ? 1 : 0) + (givesRecovery ? 1 : 0)

    function unlockWithKey() {
        page.backend.unlock(secondPassword.text, "", true, pin.text);
    }
    function unlockTwo() {
        page.backend.unlock(password.text, recovery.text, page.givesKey, pin.text);
    }

    Connections {
        target: page.backend
        function onFinished(op, ok, message) {
            if (op !== "unlock") return;
            // "PIN needed" and "second factor needed" are questions, not
            // failures: keep what was typed and ask only for the missing part.
            if (message === "pinRequired") {
                page.needPin = true;
                pin.forceActiveFocus();
                return;
            }
            if (message === "passwordRequired") {
                page.needSecondFactor = true;
                secondPassword.forceActiveFocus();
                return;
            }
            if (!ok) {
                password.text = "";
                pin.text = "";
            }
        }
    }

    // One centered column; every control has the same width.
    ColumnLayout {
        id: column
        readonly property real controlWidth: Math.min(page.width - Kirigami.Units.gridUnit * 2, Kirigami.Units.gridUnit * 20)
        spacing: Kirigami.Units.largeSpacing

        Item { Layout.preferredHeight: Kirigami.Units.gridUnit }

        Kirigami.Icon {
            Layout.alignment: Qt.AlignHCenter
            source: "security-high"
            implicitWidth: Kirigami.Units.iconSizes.enormous
            implicitHeight: implicitWidth
        }
        Kirigami.Heading {
            Layout.alignment: Qt.AlignHCenter
            level: 2
            text: qsTr("Vault on %1").arg(page.backend.cardUid)
        }
        QQC2.Label {
            Layout.alignment: Qt.AlignHCenter
            opacity: 0.7
            text: page.backend.cardKind
        }

        Kirigami.InlineMessage {
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: column.controlWidth
            visible: page.backend.securityNotes.length > 0
            type: Kirigami.MessageType.Warning
            // Only the first sentence here; the card information explains
            // the rest (issue #23).
            text: page.backend.securityNotes.split("\n")[0]
            actions: [
                Kirigami.Action {
                    text: qsTr("What this means")
                    icon.name: "documentinfo"
                    onTriggered: applicationWindow().showCardInfo()
                }
            ]
        }

        QQC2.Label {
            visible: page.twoFactor
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: column.controlWidth
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            text: qsTr("Two-factor vault: give any two of your unlock methods (%1 of 2).").arg(page.given)
        }

        // Security key
        QQC2.Button {
            visible: page.hasKey && !page.twoFactor
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: column.controlWidth
            text: page.backend.fidoKeyPresent ? qsTr("Unlock with security key") : qsTr("Plug in your security key")
            icon.name: "auth-sim"
            enabled: page.backend.fidoKeyPresent && !page.backend.busy
            onClicked: page.unlockWithKey()
        }
        QQC2.CheckBox {
            id: useKey
            visible: page.hasKey && page.twoFactor
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: column.controlWidth
            checked: true
            enabled: page.backend.fidoKeyPresent
            text: page.backend.fidoKeyPresent ? qsTr("Use my security key (touch it when it blinks)") : qsTr("Security key: plug it in to use it")
        }
        Kirigami.PasswordField {
            id: pin
            // Always in place for a vault with a key (no jumping layout);
            // in a two-factor vault only while the key is being used.
            visible: page.hasKey && (!page.twoFactor || useKey.checked)
            enabled: page.pinOpen
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: column.controlWidth
            placeholderText: page.pinOpen ? qsTr("Security key PIN") : qsTr("Security key PIN – only if the key asks for it")
            onAccepted: page.twoFactor ? page.unlockTwo() : page.unlockWithKey()
        }
        // Older "key + password" slots ask for the password with the key.
        Kirigami.PasswordField {
            id: secondPassword
            visible: page.hasKey && page.needSecondFactor && !page.twoFactor
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: column.controlWidth
            placeholderText: qsTr("Vault password (second factor)")
            onAccepted: page.unlockWithKey()
        }

        // "or" between methods (each opens on its own)
        RowLayout {
            visible: page.hasKey && page.hasPassword && !page.twoFactor
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: column.controlWidth
            Kirigami.Separator { Layout.fillWidth: true }
            QQC2.Label { text: qsTr("or"); opacity: 0.7 }
            Kirigami.Separator { Layout.fillWidth: true }
        }

        // Password
        Kirigami.PasswordField {
            id: password
            visible: page.hasPassword
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: column.controlWidth
            placeholderText: qsTr("Vault password")
            onAccepted: {
                if (page.twoFactor) {
                    if (page.given >= 2) page.unlockTwo();
                } else if (text.length > 0) {
                    page.backend.unlock(text, "", false, "");
                }
            }
        }
        QQC2.Button {
            visible: page.hasPassword && !page.twoFactor
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: column.controlWidth
            text: qsTr("Unlock with password")
            icon.name: "unlock"
            enabled: password.text.length > 0 && !page.backend.busy
            onClicked: page.backend.unlock(password.text, "", false, "")
        }

        // Recovery key
        QQC2.Button {
            visible: page.hasRecovery && !page.showRecovery
            flat: true
            Layout.alignment: Qt.AlignHCenter
            text: qsTr("Use recovery key …")
            onClicked: {
                page.showRecovery = true;
                recovery.forceActiveFocus();
            }
        }
        QQC2.TextField {
            id: recovery
            visible: page.showRecovery
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: column.controlWidth
            placeholderText: "XXXX-XXXX-XXXX-…"
            font.family: "monospace"
            echoMode: TextInput.Password
            onAccepted: {
                if (page.twoFactor) {
                    if (page.given >= 2) page.unlockTwo();
                } else if (text.length > 0) {
                    page.backend.unlock("", text, false, "");
                }
            }
        }
        QQC2.Button {
            visible: page.showRecovery && !page.twoFactor
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: column.controlWidth
            text: qsTr("Unlock with recovery key")
            enabled: recovery.text.length > 0 && !page.backend.busy
            onClicked: page.backend.unlock("", recovery.text, false, "")
        }

        // Two-factor: one button for everything given.
        QQC2.Button {
            visible: page.twoFactor
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: column.controlWidth
            text: qsTr("Unlock")
            icon.name: "unlock"
            enabled: page.given >= 2 && !page.backend.busy
            onClicked: page.unlockTwo()
        }
    }
}
