import QtQuick
import QtQuick.Shapes
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// The WayLine mark from the app icon, a route through three stops, drawn in a
// single color so it takes the bar's foreground like the built-in glyphs.
// Laid out on a 24-unit grid, the size Material Design icons are drawn at.
Item {
  id: root

  property real iconSize: Style.font.icon
  property color color: Commons.Color.foreground
  property color badgeColor: Commons.Color.urgent
  // The service is not answering.
  property bool crossed: false
  // Something needs the user, such as a disconnected capture helper.
  property bool warning: false

  readonly property real unit: iconSize / 24
  readonly property real stroke: 3.2 * unit
  readonly property real stopSize: 6.4 * unit

  width: iconSize
  height: iconSize
  implicitWidth: iconSize
  implicitHeight: iconSize

  Shape {
    anchors.fill: parent
    preferredRendererType: Shape.CurveRenderer

    ShapePath {
      strokeColor: root.color
      strokeWidth: root.stroke
      fillColor: "transparent"
      capStyle: ShapePath.RoundCap
      joinStyle: ShapePath.RoundJoin
      startX: 3.5 * root.unit
      startY: 4.5 * root.unit
      PathLine { x: 7.75 * root.unit; y: 19.5 * root.unit }
      PathLine { x: 12 * root.unit; y: 10.5 * root.unit }
      PathLine { x: 16.25 * root.unit; y: 19.5 * root.unit }
      PathLine { x: 20.5 * root.unit; y: 4.5 * root.unit }
    }
  }

  Stop { cx: 3.5; cy: 4.5 }
  Stop { cx: 12; cy: 10.5 }
  Stop { cx: 20.5; cy: 4.5 }

  Rectangle {
    visible: root.crossed
    anchors.centerIn: parent
    width: parent.width * 1.22
    height: Math.max(2, parent.height * 0.12)
    radius: height / 2
    color: root.color
    rotation: -45
  }

  BorderSurface {
    visible: root.warning
    width: Math.max(7, parent.width * 0.42)
    height: width
    radius: width / 2
    color: root.badgeColor
    anchors.right: parent.right
    anchors.bottom: parent.bottom
    borderSpec: Border.flat(Commons.Color.popups.background, 1)

    Text {
      anchors.centerIn: parent
      text: "!"
      color: Commons.Color.background
      font.family: Style.font.family
      font.pixelSize: Math.max(6, parent.height * 0.72)
      font.bold: true
    }
  }

  component Stop: Rectangle {
    property real cx: 0
    property real cy: 0
    x: cx * root.unit - width / 2
    y: cy * root.unit - height / 2
    width: root.stopSize
    height: root.stopSize
    radius: width / 2
    color: root.color
    antialiasing: true
  }
}
