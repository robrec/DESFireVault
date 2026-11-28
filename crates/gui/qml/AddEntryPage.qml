// SPDX-License-Identifier: GPL-3.0-or-later
// Add a secret: choose the type, enter it (checked), answer control
// questions (BIP39), then it is written to the card and verified.
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

Kirigami.ScrollablePage {
    id: page
    required property var backend
    title: qsTr("Add secret")

    // type -> input -> quiz -> saving
    property string step: "type"
    property string kind: ""
    property var words: []
    property var suggestions: []
    property var quiz: []
    property int quizIndex: 0
    property string problem: ""

    readonly property var kinds: [
        { kind: "bip39", title: qsTr("BIP39 seed"), text: qsTr("12–24 recovery words of a crypto wallet"), icon: "wallet-open" },
        { kind: "bip39-passphrase", title: qsTr("BIP39 passphrase"), text: qsTr("The optional \"25th word\" (safer stored apart from the seed)"), icon: "dialog-password" },
        { kind: "text", title: qsTr("Password / text"), text: qsTr("A passphrase, password, PIN or note"), icon: "password-copy" },
        { kind: "ssh", title: qsTr("SSH private key"), text: qsTr("OpenSSH key, pasted as text"), icon: "network-server-symbolic" }
    ]

    function choose(k) {
        kind = k;
        step = "input";
        problem = "";
        words = [];
        label.forceActiveFocus();
    }

    function secretText() {
        if (kind === "bip39") return words.join(" ");
        if (kind === "ssh") return sshField.text;
        return secretField.text;
    }

    function updateSuggestions() {
        const w = wordField.text.trim().toLowerCase();
        suggestions = w.length > 0 ? JSON.parse(backend.bip39Suggest(w)) : [];
    }

    function acceptWord() {
        const w = wordField.text.trim().toLowerCase();
        if (w.length === 0) return;
        let pick = "";
        if (suggestions.indexOf(w) >= 0) pick = w;
        else if (suggestions.length === 1) pick = suggestions[0];
        if (pick === "") {
            problem = suggestions.length === 0 ? qsTr("\"%1\" is not a BIP39 word.").arg(w) : qsTr("Keep typing - several words match.");
            return;
        }
        words = words.concat([pick]);
        wordField.text = "";
        problem = "";
    }

    function next() {
        if (label.text.trim().length === 0) {
            problem = qsTr("Give the entry a name.");
            return;
        }
        if (kind === "text" || kind === "bip39-passphrase") {
            if (secretField.text !== secretField2.text) {
                problem = qsTr("The two entries are not the same.");
                return;
            }
        }
        const p = backend.checkSecret(kind, secretText());
        if (p.length > 0) {
            problem = p;
            return;
        }
        problem = "";
        if (kind === "bip39") {
            quiz = JSON.parse(backend.bip39Quiz(secretText()));
            quizIndex = 0;
            step = "quiz";
        } else {
            save();
        }
    }

    function answer(i) {
        if (i !== quiz[quizIndex].answer) {
            problem = qsTr("Wrong. Compare the words with your paper backup and correct them.");
            step = "input";
            return;
        }
        if (quizIndex + 1 < quiz.length) {
            quizIndex += 1;
        } else {
            save();
        }
    }

    function save() {
        step = "saving";
        backend.addEntry(kind, label.text.trim(), secretText());
    }

    function clearSecrets() {
        words = [];
        secretField.text = "";
        secretField2.text = "";
        sshField.text = "";
        wordField.text = "";
        quiz = [];
    }

    Connections {
        target: page.backend
        function onFinished(op, ok, message) {
            if (op !== "add") return;
            if (ok) {
                page.clearSecrets();
                applicationWindow().pageStack.pop();
            } else {
                page.problem = message;
                page.step = "input";
            }
        }
    }

    Component.onDestruction: clearSecrets()

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        // Step 1: type
        Repeater {
            model: page.step === "type" ? page.kinds : []
            QQC2.ItemDelegate {
                required property var modelData
                Layout.fillWidth: true
                onClicked: page.choose(modelData.kind)
                contentItem: RowLayout {
                    spacing: Kirigami.Units.largeSpacing
                    Kirigami.Icon {
                        source: modelData.icon
                        implicitWidth: Kirigami.Units.iconSizes.large
                        implicitHeight: implicitWidth
                    }
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 0
                        Kirigami.Heading { text: modelData.title; level: 3 }
                        QQC2.Label {
                            Layout.fillWidth: true
                            text: modelData.text
                            wrapMode: Text.WordWrap
                            opacity: 0.7
                        }
                    }
                }
            }
        }

        // Step 2: input
        Kirigami.FormLayout {
            visible: page.step === "input"
            Layout.fillWidth: true

            QQC2.TextField {
                id: label
                Kirigami.FormData.label: qsTr("Name:")
                placeholderText: qsTr("e.g. Ledger cold wallet")
                maximumLength: 64
            }

            // BIP39: word by word with suggestions
            QQC2.Label {
                visible: page.kind === "bip39"
                Kirigami.FormData.label: qsTr("Words:")
                text: page.words.length === 0 ? qsTr("none yet") : qsTr("%1 words").arg(page.words.length)
            }
            Flow {
                visible: page.kind === "bip39" && page.words.length > 0
                Layout.fillWidth: true
                spacing: Kirigami.Units.smallSpacing
                Repeater {
                    model: page.words
                    Kirigami.Chip {
                        required property int index
                        required property string modelData
                        text: (index + 1) + ". " + modelData
                        closable: index === page.words.length - 1
                        checkable: false
                        onRemoved: page.words = page.words.slice(0, -1)
                    }
                }
            }
            QQC2.TextField {
                id: wordField
                visible: page.kind === "bip39" && page.words.length < 24
                Kirigami.FormData.label: qsTr("Word %1:").arg(page.words.length + 1)
                placeholderText: qsTr("type 3–4 letters, Enter to take it")
                inputMethodHints: Qt.ImhNoPredictiveText | Qt.ImhSensitiveData | Qt.ImhNoAutoUppercase
                onTextChanged: page.updateSuggestions()
                onAccepted: page.acceptWord()
                Keys.onPressed: (event) => {
                    if (event.key === Qt.Key_Backspace && text.length === 0 && page.words.length > 0) {
                        page.words = page.words.slice(0, -1);
                        event.accepted = true;
                    }
                }
            }
            Flow {
                visible: page.kind === "bip39" && page.suggestions.length > 0
                Layout.fillWidth: true
                spacing: Kirigami.Units.smallSpacing
                Repeater {
                    model: page.suggestions
                    QQC2.Button {
                        required property string modelData
                        text: modelData
                        flat: true
                        onClicked: { wordField.text = modelData; page.acceptWord(); wordField.forceActiveFocus(); }
                    }
                }
            }

            // Text / passphrase
            Kirigami.PasswordField {
                id: secretField
                visible: page.kind === "text" || page.kind === "bip39-passphrase"
                Kirigami.FormData.label: qsTr("Secret:")
            }
            Kirigami.PasswordField {
                id: secretField2
                visible: page.kind === "text" || page.kind === "bip39-passphrase"
                Kirigami.FormData.label: qsTr("Repeat:")
            }

            // SSH key
            QQC2.TextArea {
                id: sshField
                visible: page.kind === "ssh"
                Kirigami.FormData.label: qsTr("Private key:")
                Layout.fillWidth: true
                // Grow with the key, so nothing below is covered.
                Layout.preferredHeight: Math.max(Kirigami.Units.gridUnit * 10, implicitHeight)
                placeholderText: "-----BEGIN OPENSSH PRIVATE KEY-----"
                font.family: "monospace"
                wrapMode: TextEdit.WrapAnywhere
            }
            QQC2.Label {
                readonly property string summary: page.kind === "ssh" && sshField.text.length > 0 ? page.backend.sshKeySummary(sshField.text) : ""
                readonly property string error: page.kind === "ssh" && sshField.text.length > 0 && summary.length === 0 ? page.backend.checkSecret("ssh", sshField.text) : ""
                visible: page.kind === "ssh" && sshField.text.length > 0
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: summary.length > 0 ? Kirigami.Theme.positiveTextColor : Kirigami.Theme.negativeTextColor
                text: summary.length > 0 ? summary : error
            }
        }

        // Step 3: control questions
        ColumnLayout {
            visible: page.step === "quiz" && page.quiz.length > 0
            Layout.fillWidth: true
            spacing: Kirigami.Units.largeSpacing
            Kirigami.Heading {
                Layout.fillWidth: true
                level: 3
                wrapMode: Text.WordWrap
                text: page.quiz.length > 0
                    ? qsTr("Question %1 of %2: which word is at position %3?").arg(page.quizIndex + 1).arg(page.quiz.length).arg(page.quiz[page.quizIndex].position)
                    : ""
            }
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                opacity: 0.7
                text: qsTr("Answer from your paper backup, not from memory.")
            }
            GridLayout {
                columns: 2
                Layout.alignment: Qt.AlignHCenter
                Repeater {
                    model: page.quiz.length > 0 ? page.quiz[page.quizIndex].options : []
                    QQC2.Button {
                        required property int index
                        required property string modelData
                        Layout.fillWidth: true
                        Layout.minimumWidth: Kirigami.Units.gridUnit * 7
                        text: modelData
                        onClicked: page.answer(index)
                    }
                }
            }
        }

        QQC2.BusyIndicator {
            visible: page.step === "saving"
            Layout.alignment: Qt.AlignHCenter
            running: visible
        }
        QQC2.Label {
            visible: page.step === "saving"
            Layout.alignment: Qt.AlignHCenter
            text: qsTr("Writing to the card and reading it back …")
        }

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            visible: page.problem.length > 0
            type: Kirigami.MessageType.Error
            text: page.problem
        }

        RowLayout {
            visible: page.step === "input"
            Layout.alignment: Qt.AlignRight
            QQC2.Button {
                text: qsTr("Back")
                onClicked: { page.clearSecrets(); page.step = "type"; page.problem = ""; }
            }
            QQC2.Button {
                text: page.kind === "bip39" ? qsTr("Check and continue") : qsTr("Save to card")
                icon.name: page.kind === "bip39" ? "go-next" : "document-save"
                enabled: !page.backend.busy
                onClicked: page.next()
            }
        }
    }
}
