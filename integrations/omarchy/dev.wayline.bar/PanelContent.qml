import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// The panel under the bar icon: routing status and its switch, traffic, the
// profiles, and the actions, with the keyboard cursor Omarchy's own panels
// use. The widget owns the data and runs the commands this asks for.
PanelKeyCatcher {
  id: panelContent

  property var summary: null
  property real bytesPerSecond: 0
  property bool busy: false
  property string failure: ""
  property string switchingProfile: ""
  property color foreground: Commons.Color.foreground
  property color urgent: Commons.Color.urgent
  property string fontFamily: Style.font.family

  signal operate(var args)
  signal openDesktop()

  readonly property string engine: summary ? summary.engine : "offline"
  readonly property bool routing: engine === "running"
  readonly property bool live: engine === "running" || engine === "paused"
  readonly property bool tunnel: summary !== null && summary.capture_backend === "tun"
  readonly property string toggleAction: routing ? (tunnel ? "stop" : "pause") : engine === "paused" ? "resume" : "start"
  readonly property var profiles: summary ? summary.profiles : []
  readonly property var actions: live && !tunnel ? ["stop", "desktop"] : ["desktop"]
  readonly property color dim: Qt.darker(foreground, 1.55)
  readonly property real actionWidth: (width - Style.space(8) * (actions.length - 1)) / actions.length

  property bool cursorActive: false
  property string focusSection: "header"
  property int profileIndex: 0
  property int actionIndex: 0

  implicitHeight: column.implicitHeight

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  function reset() {
    cursorActive = false
    flick.contentY = 0
  }

  function formatBytes(bytes) {
    const units = [[4, "TiB"], [3, "GiB"], [2, "MiB"], [1, "KiB"]]
    for (const [power, unit] of units) {
      const scale = Math.pow(1024, power)
      if (bytes >= scale) return Commons.I18n.formatNumber(bytes / scale, 1) + " " + unit
    }
    return Commons.I18n.formatNumber(Math.round(bytes)) + " B"
  }

  function toggleRouting() {
    if (summary && !busy) operate([toggleAction])
  }

  function switchProfile(profile) {
    if (!summary || busy || profile.id === summary.profile.id) return
    operate(["switch", profile.id, String(summary.revision)])
  }

  function runAction(name) {
    if (name === "desktop") openDesktop()
    else if (name === "stop" && !busy) operate(["stop"])
  }

  function ensureCursor() {
    if (focusSection === "header" && !summary) focusSection = profiles.length > 0 ? "profiles" : "actions"
    if (focusSection === "profiles" && profiles.length === 0) focusSection = summary ? "header" : "actions"
    profileIndex = Math.max(0, Math.min(profileIndex, profiles.length - 1))
    actionIndex = Math.max(0, Math.min(actionIndex, actions.length - 1))
  }

  function moveCursor(dx, dy) {
    ensureCursor()
    if (dy > 0) {
      if (focusSection === "header") {
        focusSection = profiles.length > 0 ? "profiles" : "actions"
        profileIndex = 0
      } else if (focusSection === "profiles") {
        if (profileIndex < profiles.length - 1) profileIndex++
        else focusSection = "actions"
      }
    } else if (dy < 0) {
      if (focusSection === "actions") {
        if (profiles.length > 0) {
          focusSection = "profiles"
          profileIndex = profiles.length - 1
        } else if (summary) {
          focusSection = "header"
        }
      } else if (focusSection === "profiles") {
        if (profileIndex > 0) profileIndex--
        else if (summary) focusSection = "header"
      }
    } else if (focusSection === "actions") {
      actionIndex = Math.max(0, Math.min(actions.length - 1, actionIndex + dx))
    }
    scrollCursorIntoView()
  }

  function activateCursor() {
    ensureCursor()
    if (focusSection === "header") toggleRouting()
    else if (focusSection === "profiles") switchProfile(profiles[profileIndex])
    else runAction(actions[actionIndex])
  }

  function setCursor(section, index) {
    cursorActive = true
    focusSection = section
    if (section === "profiles") profileIndex = index
    else if (section === "actions") actionIndex = index
  }

  function scrollCursorIntoView() {
    const item = focusSection === "profiles" ? profileColumn.children[profileIndex]
      : focusSection === "actions" ? actionRow : header
    if (!item) return
    Qt.callLater(function() {
      const margin = Style.space(6)
      const top = item.mapToItem(flick.contentItem, 0, 0).y
      const bottom = top + item.height
      if (top < flick.contentY + margin) flick.contentY = Math.max(0, top - margin)
      else if (bottom > flick.contentY + flick.height - margin)
        flick.contentY = Math.min(Math.max(0, flick.contentHeight - flick.height), bottom + margin - flick.height)
    })
  }

  onMoveRequested: function(dx, dy) {
    if (!cursorActive) {
      cursorActive = true
      ensureCursor()
      return
    }
    moveCursor(dx, dy)
  }
  onActivateRequested: if (cursorActive) activateCursor()
  onTextKey: function(text) {
    if (text === "p" || text === "P") toggleRouting()
    else if (text === "o" || text === "O") openDesktop()
  }
  onSummaryChanged: ensureCursor()

  Flickable {
    id: flick
    anchors.fill: parent
    contentWidth: width
    contentHeight: column.implicitHeight
    clip: true
    boundsBehavior: Flickable.StopAtBounds
    flickableDirection: Flickable.VerticalFlick
    interactive: contentHeight > height
    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

    Column {
      id: column
      width: flick.width
      spacing: Style.space(12)

      Item {
        id: header
        width: parent.width
        implicitHeight: hero.implicitHeight

        PanelHero {
          id: hero
          width: parent.width
          title: "WayLine"
          meta: strings.t(panelContent.engine)
          foreground: panelContent.foreground
          fontFamily: panelContent.fontFamily
          iconComponent: Component {
            WayLineIcon {
              iconSize: Style.font.display
              color: panelContent.routing ? panelContent.foreground : panelContent.dim
              badgeColor: panelContent.urgent
              crossed: panelContent.summary === null
              warning: panelContent.engine === "disconnected"
            }
          }
          trailingControl: Component {
            ToggleSwitch {
              id: routingSwitch
              visible: panelContent.summary !== null
              checked: panelContent.routing
              busy: panelContent.busy
              hasCursor: panelContent.cursorActive && panelContent.focusSection === "header"
              foreground: panelContent.foreground
              onHovered: function(on) { if (on) panelContent.setCursor("header", 0) }
              onToggled: panelContent.toggleRouting()

              PanelToolTip {
                visible: routingSwitch.containsMouse
                text: strings.t(panelContent.toggleAction)
                fontFamily: panelContent.fontFamily
              }
            }
          }
        }
      }

      Text {
        visible: panelContent.failure !== "" || panelContent.summary === null
        width: parent.width
        textFormat: Text.PlainText
        text: panelContent.failure !== "" ? panelContent.failure : strings.t("offlineHelp")
        color: panelContent.failure !== "" ? panelContent.urgent : panelContent.dim
        font.family: panelContent.fontFamily
        font.pixelSize: Style.font.bodySmall
        wrapMode: Text.Wrap
      }

      GridLayout {
        visible: panelContent.live
        width: parent.width
        columns: 4
        columnSpacing: Style.space(20)
        rowSpacing: Style.spacing.labelGap

        InfoLabel { text: strings.t("proxied") }
        InfoValue { text: Commons.I18n.formatNumber(panelContent.summary?.traffic.active_proxied ?? 0) }
        InfoLabel { text: strings.t("connections") }
        InfoValue { text: Commons.I18n.formatNumber(panelContent.summary?.traffic.active_connections ?? 0) }

        InfoLabel { text: strings.t("rate") }
        InfoValue { text: panelContent.formatBytes(panelContent.bytesPerSecond) + "/s" }
        InfoLabel { text: strings.t("transferred") }
        InfoValue { text: panelContent.formatBytes(panelContent.summary?.traffic.proxy_bytes ?? 0) }
      }

      PanelSeparator {
        visible: panelContent.profiles.length > 0
        foreground: panelContent.foreground
      }

      Column {
        visible: panelContent.profiles.length > 0
        width: parent.width
        spacing: Style.space(10)

        PanelSectionHeader {
          text: strings.t("profiles")
          foreground: panelContent.foreground
          fontFamily: panelContent.fontFamily
        }

        Column {
          id: profileColumn
          width: parent.width
          spacing: Style.space(4)

          Repeater {
            model: panelContent.profiles
            ProfileRow {
              required property var modelData
              required property int index
              width: profileColumn.width
              profile: modelData
              rowIndex: index
            }
          }
        }
      }

      PanelSeparator { foreground: panelContent.foreground }

      Row {
        id: actionRow
        width: parent.width
        spacing: Style.space(8)

        ActionButton {
          visible: panelContent.live && !panelContent.tunnel
          name: "stop"
          iconText: "󰓛"
          enabled: !panelContent.busy
        }
        ActionButton {
          name: "desktop"
          iconText: "󰏌"
        }
      }
    }
  }

  component ProfileRow: CursorSurface {
    id: row
    property var profile: null
    property int rowIndex: 0
    readonly property bool currentProfile: profile !== null && panelContent.summary !== null
      && profile.id === panelContent.summary.profile.id
    readonly property bool switching: profile !== null && panelContent.switchingProfile === String(profile.id)

    hasCursor: panelContent.cursorActive && panelContent.focusSection === "profiles" && panelContent.profileIndex === rowIndex
    current: currentProfile
    foreground: panelContent.foreground
    implicitHeight: profileName.implicitHeight + Style.spacing.xl * 2

    MouseArea {
      anchors.fill: parent
      hoverEnabled: true
      cursorShape: row.currentProfile ? Qt.ArrowCursor : Qt.PointingHandCursor
      onEntered: panelContent.setCursor("profiles", row.rowIndex)
      onClicked: panelContent.switchProfile(row.profile)
    }

    RowLayout {
      anchors.left: parent.left
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      anchors.leftMargin: Style.space(10)
      anchors.rightMargin: Style.space(10)
      spacing: Style.space(10)

      Text {
        text: row.currentProfile ? "󰐾" : "󰐽"
        color: row.currentProfile || row.switching ? panelContent.foreground : panelContent.dim
        font.family: panelContent.fontFamily
        font.pixelSize: Style.font.icon
        Layout.alignment: Qt.AlignVCenter
        // Settles back to full once the switch lands and `switching` drops.
        opacity: row.switching ? 0.35 : 1

        SequentialAnimation on opacity {
          running: row.switching && !Style.reduceMotion
          loops: Animation.Infinite
          NumberAnimation { to: 1.0; duration: Style.duration(420); easing.type: Easing.InOutQuad }
          NumberAnimation { to: 0.35; duration: Style.duration(420); easing.type: Easing.InOutQuad }
        }
      }

      Text {
        id: profileName
        Layout.fillWidth: true
        Layout.alignment: Qt.AlignVCenter
        textFormat: Text.PlainText
        text: String(row.profile ? row.profile.name : "")
        color: panelContent.foreground
        font.family: panelContent.fontFamily
        font.pixelSize: Style.font.body
        font.bold: row.currentProfile
        elide: Text.ElideRight
      }
    }
  }

  component ActionButton: Button {
    required property string name
    readonly property int slot: panelContent.actions.indexOf(name)

    width: panelContent.actionWidth
    text: strings.t(name)
    foreground: panelContent.foreground
    fontFamily: panelContent.fontFamily
    verticalPadding: Style.space(8)
    bordered: true
    opacity: enabled ? 1 : 0.5
    hasCursor: panelContent.cursorActive && panelContent.focusSection === "actions" && panelContent.actionIndex === slot
    onHovered: function(on) { if (on) panelContent.setCursor("actions", slot) }
    onClicked: panelContent.runAction(name)
  }

  component InfoLabel: Text {
    textFormat: Text.PlainText
    color: panelContent.foreground
    opacity: 0.6
    font.family: panelContent.fontFamily
    font.pixelSize: Style.font.bodySmall
  }

  component InfoValue: Text {
    Layout.fillWidth: true
    horizontalAlignment: Text.AlignRight
    textFormat: Text.PlainText
    color: panelContent.foreground
    font.family: panelContent.fontFamily
    font.pixelSize: Style.font.bodySmall
  }
}
