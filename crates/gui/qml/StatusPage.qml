// SPDX-License-Identifier: GPL-3.0-or-later
// Shown while there is no usable card: no reader, no card, not a DESFire.
import QtQuick
import org.kde.kirigami as Kirigami

Kirigami.Page {
    id: page
    required property var backend
    title: "DESFireVault"

    Kirigami.PlaceholderMessage {
        anchors.centerIn: parent
        width: parent.width - Kirigami.Units.gridUnit * 4
        // Reader ready, no card: a card coming down onto a reader
        // (scripts/make_tray_icons.py), not the shield of the vault. Given as
        // icon.name: PlaceholderMessage uses icon.source only if it is text.
        icon.color: page.backend.state === "noCard" ? "transparent" : Kirigami.Theme.textColor
        icon.name: {
            switch (page.backend.state) {
            case "noReader": return "network-disconnect";
            case "noCard": return Qt.resolvedUrl("../icons/place-card.svg").toString();
            case "notDesfire": return "dialog-warning";
            case "unfinished": return "dialog-warning";
            default: return "security-high";
            }
        }
        text: {
            switch (page.backend.state) {
            case "noReader": return qsTr("Connect the Proxmark3");
            case "noCard": return qsTr("Place your card or implant on the reader");
            case "notDesfire": return qsTr("This is not a usable DESFire card");
            case "unfinished": return qsTr("Unfinished vault setup on this card");
            default: return qsTr("Looking for a card …");
            }
        }
        explanation: {
            switch (page.backend.state) {
            case "noReader": return qsTr("DESFireVault talks to the card through a Proxmark3 on USB.");
            case "noCard": return qsTr("Keep it still on the HF antenna. Implants can need some searching for the right spot.");
            case "notDesfire": return qsTr("Card %1 answered, but not as a MIFARE DESFire EV1/EV2/EV3.").arg(page.backend.cardUid);
            case "unfinished": return qsTr("Setting up a vault was interrupted. Run `desfirevault init` to clean it up.");
            default: return "";
            }
        }
    }
}
