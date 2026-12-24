import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui as Ui

Ui.BarWidget {
  id: root
  moduleName: "dev.wayline.bar"
  implicitWidth: icon.implicitWidth
  implicitHeight: icon.implicitHeight

  property bool panelOpen: false
  property var summary: null
  property string failure: ""
  property string switchingProfile: ""
  property real bytesPerSecond: 0
  property real sampleTime: 0
  readonly property string engine: summary ? summary.engine : "offline"
  readonly property color barForeground: bar ? bar.barForeground : Commons.Color.foreground

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  function open() {
    if (panelOpen) return
    panelOpen = true
    refresh()
    if (panel.loadedContent) panel.loadedContent.reset()
    Qt.callLater(function() { if (panel.loadedContent) panel.loadedContent.forceActiveFocus() })
  }
  function close() { panelOpen = false }
  function toggle() { panelOpen ? close() : open() }
  function refresh() {
    if (!poll.running && !action.running) poll.running = true
  }
  function operate(args) {
    if (action.running) return
    failure = ""
    switchingProfile = args[0] === "switch" ? String(args[1]) : ""
    action.command = ["wayline-ctl"].concat(args)
    action.running = true
  }
  function accept(text) {
    try {
      const reply = JSON.parse(text)
      const next = reply.data
      if (reply.v !== 1 || !reply.ok || !next.traffic || !Array.isArray(next.profiles)
          || !["running", "paused", "stopped", "disconnected"].includes(next.engine))
        throw new Error("Invalid WayLine summary")
      const now = Date.now()
      bytesPerSecond = summary && summary.pid === next.pid && now > sampleTime
        ? Math.max(0, next.traffic.proxy_bytes - summary.traffic.proxy_bytes) * 1000 / (now - sampleTime) : 0
      summary = next
      sampleTime = now
    } catch (_) {
      summary = null
      bytesPerSecond = 0
    }
  }

  Timer {
    running: true
    triggeredOnStart: true
    repeat: true
    interval: root.panelOpen ? 1000 : 8000
    onTriggered: root.refresh()
  }
  Process {
    id: poll
    command: ["wayline-ctl", "summary"]
    stdout: StdioCollector { onStreamFinished: root.accept(text) }
  }
  Process {
    id: action
    stdout: StdioCollector { id: actionOutput }
    onExited: function(code, status) {
      if (code !== 0 || status !== 0) {
        let code = ""
        try { code = JSON.parse(actionOutput.text).code } catch (_) {}
        root.failure = strings.t(code.startsWith("capture_") ? "captureFailed" : code === "conflict" ? "conflict" : "actionFailed")
      }
      root.switchingProfile = ""
      Qt.callLater(root.refresh)
    }
  }

  Ui.BarIconButton {
    id: icon
    anchors.fill: parent
    bar: root.bar
    tooltipText: strings.t("tooltip").arg(strings.t(root.engine))
    iconComponent: Component {
      Item {
        WayLineIcon {
          x: (parent.width - width) / 2
          y: (parent.height - height) / 2
          iconSize: icon.iconSize
          color: root.engine === "running" ? root.barForeground : Qt.darker(root.barForeground, 1.55)
          badgeColor: root.bar ? root.bar.urgent : Commons.Color.urgent
          crossed: root.summary === null
          warning: root.engine === "disconnected"
        }
      }
    }
    onPressed: function(button) {
      if (button === Qt.LeftButton) root.toggle()
    }
  }

  Ui.KeyboardPanel {
    id: panel
    anchorItem: icon
    bar: root.bar
    owner: root
    open: root.panelOpen
    focusTarget: panel.loadedContent
    contentWidth: panel.fittedContentWidth(Style.space(340))
    contentHeight: panel.fittedContentHeight(panel.loadedContentHeight, Style.space(560))

    content: PanelContent {
      anchors.fill: parent
      summary: root.summary
      bytesPerSecond: root.bytesPerSecond
      busy: action.running
      failure: root.failure
      switchingProfile: root.switchingProfile
      foreground: root.bar ? root.bar.foreground : Commons.Color.foreground
      urgent: root.bar ? root.bar.urgent : Commons.Color.urgent
      fontFamily: root.bar ? root.bar.fontFamily : Style.font.family
      onOperate: function(args) { root.operate(args) }
      onOpenDesktop: {
        root.close()
        Quickshell.execDetached(["wayline"])
      }
      onCloseRequested: root.close()
      onTabRequested: function(direction) {
        if (root.bar && typeof root.bar.switchPanelFrom === "function") root.bar.switchPanelFrom(root, direction)
      }
    }
  }
}
