// SPDX-License-Identifier: GPL-3.0-or-later
// Choose the Proxmark3 this window uses (issue #26). Readers are named by
// the USB socket they are plugged into, which stays the same across
// restarts (ttyACM0/ttyACM1 depend on the order of plugging in). The choice
// is saved and used at the next start without a port on the command line.
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

Kirigami.ScrollablePage {
    id: page
    required property var backend
    title: qsTr("Reader")

    property var readers: []
    function reload() {
        page.readers = JSON.parse(page.backend.readersJson());
        page.backend.refreshReaders();
    }
    Component.onCompleted: reload()

    actions: [
        Kirigami.Action {
            text: qsTr("Look again")
            icon.name: "view-refresh"
            onTriggered: page.reload()
        }
    ]

    // Plugging a reader in or out shows up without a click.
    Timer {
        interval: 3000
        repeat: true
        running: true
        onTriggered: page.reload()
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: qsTr("Choose the Proxmark3 this window works with. Readers are named by the USB socket they are plugged into, so keep each reader in its socket. The choice is saved for the next start.")
        }

        Kirigami.PlaceholderMessage {
            Layout.fillWidth: true
            visible: page.readers.length === 0
            icon.name: "drive-removable-media-usb"
            text: qsTr("No Proxmark3 connected")
            explanation: qsTr("Connect the reader; it shows up here by itself.")
        }

        Repeater {
            model: page.readers
            delegate: QQC2.RadioButton {
                required property var modelData
                Layout.fillWidth: true
                checked: modelData.current
                text: modelData.socket === modelData.device.replace("/dev/", "")
                    ? modelData.socket
                    : qsTr("%1 (now %2)").arg(modelData.socket).arg(modelData.device.replace("/dev/", ""))
                onClicked: {
                    if (modelData.current) {
                        return;
                    }
                    // An open vault is locked; the worker says so itself.
                    const wasOpen = page.backend.state === "unlocked";
                    const problem = page.backend.chooseReader(modelData.path);
                    if (problem.length > 0) {
                        applicationWindow().showBanner(problem, false);
                    } else if (!wasOpen) {
                        applicationWindow().showBanner(qsTr("This window now uses the reader at %1.").arg(modelData.socket), true);
                    }
                    page.reload();
                }
            }
        }

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            visible: page.readers.length > 1
            type: Kirigami.MessageType.Information
            text: qsTr("Several readers at once: start one window per reader, each with its port, e.g. \"desfirevault-gui %1\". Its window title names the reader, and \"Start at login\" then remembers that reader.").arg(page.readers.length > 0 ? page.readers[0].path : "/dev/ttyACM0")
        }
    }
}
