// SPDX-License-Identifier: GPL-3.0-or-later
// About DESFireVault (issue #22): what it is, version, licence, author and
// contact, links to the source and the documentation.
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

Kirigami.ScrollablePage {
    id: page
    required property var backend
    title: qsTr("About DESFireVault")

    readonly property string gitUrl: "https://git.63656e63307265.dev/bartzi/DESFireVault"

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing * 2

        RowLayout {
            spacing: Kirigami.Units.largeSpacing * 2
            Kirigami.Icon {
                source: "security-high"
                implicitWidth: Kirigami.Units.iconSizes.enormous
                implicitHeight: implicitWidth
            }
            ColumnLayout {
                Layout.fillWidth: true
                Kirigami.Heading { text: "DESFireVault"; level: 1 }
                QQC2.Label {
                    text: qsTr("Version %1").arg(page.backend.appVersion())
                    opacity: 0.7
                }
                QQC2.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: qsTr("Stores seeds, passphrases, passwords and SSH keys encrypted on MIFARE DESFire cards and NFC implants - as a backup, or as a vault you always carry.")
                }
            }
        }

        Kirigami.FormLayout {
            Layout.fillWidth: true
            QQC2.Label {
                Kirigami.FormData.label: qsTr("Author:")
                text: "Bartzi"
            }
            Kirigami.UrlButton {
                Kirigami.FormData.label: qsTr("E-mail:")
                text: "desfirevault@weiss-es.net"
                url: "mailto:desfirevault@weiss-es.net"
            }
            Kirigami.UrlButton {
                Kirigami.FormData.label: qsTr("Matrix:")
                text: "bartzi@hbme.sh"
                url: "https://matrix.to/#/@bartzi:hbme.sh"
            }
            Kirigami.UrlButton {
                Kirigami.FormData.label: qsTr("Source code:")
                text: page.gitUrl
                url: page.gitUrl
            }
            Kirigami.UrlButton {
                Kirigami.FormData.label: qsTr("Report a problem:")
                text: qsTr("Issues")
                url: page.gitUrl + "/issues"
            }
            QQC2.Label {
                Kirigami.FormData.label: qsTr("Licence:")
                text: "GPL-3.0-or-later"
            }
        }

        Kirigami.Heading { level: 3; text: qsTr("How it protects your secrets") }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: qsTr("Your entries are encrypted on this computer before they reach the card (XChaCha20-Poly1305 with a random key; that key is unlocked by your password with Argon2id, your recovery key or your FIDO2 security key). On top of that the card protects the data with AES-128. The formats are documented, so other tools can read your data too.")
        }
        Flow {
            Layout.fillWidth: true
            spacing: Kirigami.Units.largeSpacing
            Kirigami.UrlButton {
                text: qsTr("Cryptography and formats")
                url: page.gitUrl + "/src/branch/main/docs/KRYPTO.md"
            }
            Kirigami.UrlButton {
                text: qsTr("Security features per card type")
                url: page.gitUrl + "/src/branch/main/docs/SICHERHEITSFUNKTIONEN.md"
            }
            Kirigami.UrlButton {
                text: qsTr("Changes per version")
                url: page.gitUrl + "/src/branch/main/CHANGELOG.md"
            }
        }

        Kirigami.Heading { level: 3; text: qsTr("Built with") }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            opacity: 0.8
            text: qsTr("Rust, Qt 6 and KDE Kirigami (via cxx-qt), the RustCrypto libraries, and the Proxmark3 as the card reader.")
        }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            opacity: 0.7
            font: Kirigami.Theme.smallFont
            text: qsTr("This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License, version 3 or later. It comes without any warranty. Keep a backup of your secrets elsewhere as well.")
        }
    }
}
