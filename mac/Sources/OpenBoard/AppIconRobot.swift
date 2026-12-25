import SwiftUI

// Shared by the app and tools/make_icon.swift, like AppIconArt.swift.

/// The app's own icon: a robot's head in the dark, with one golden edge catching the light and two lit
/// eyes. Drawn in a 1024 × 1024 grid that fills the tile, background included.
struct AppIconRobot: View {
    let isDark: Bool

    /// How much larger than its grid the head is drawn.
    private static let zoom: CGFloat = 1.18
    private static let eyes = [CGPoint(x: 412, y: 482), CGPoint(x: 648, y: 482)]

    var body: some View {
        Canvas { context, size in
            let scale = size.width / 1024
            context.scaleBy(x: scale, y: size.height / 1024)
            context.fill(Path(CGRect(x: 0, y: 0, width: 1024, height: 1024)), with: backdrop)
            context.translateBy(x: 512, y: 512)
            context.scaleBy(x: Self.zoom, y: Self.zoom)
            context.translateBy(x: -512, y: -486)
            drawHead(in: &context)
            // Blur radii are in pixels, not in the grid.
            for eye in Self.eyes { drawEye(at: eye, blur: 60 * scale, in: &context) }
            drawMouth(in: &context)
        }
    }

    private var backdrop: GraphicsContext.Shading {
        let colors = isDark
            ? [Color(hex: 0x1B2A55), Color(hex: 0x05070F)]
            : [Color(hex: 0xFFFFFF), Color(hex: 0xC9D3E8)]
        return .radialGradient(Gradient(colors: colors), center: CGPoint(x: 420, y: 380), startRadius: 0, endRadius: 760)
    }

    private func drawHead(in context: inout GraphicsContext) {
        context.fill(Self.head, with: .color(Color(hex: 0x070910)))
        let litEdge = Self.head.subtracting(Self.head.offsetBy(dx: 62, dy: 28))
        context.fill(litEdge, with: .linearGradient(
            Gradient(colors: [Color(hex: 0xFFF0B8), Color(hex: 0xF7BD40), Color(hex: 0xB56E12).opacity(0.25)]),
            startPoint: CGPoint(x: 420, y: 120), endPoint: CGPoint(x: 330, y: 840)))
    }

    private func drawEye(at center: CGPoint, blur: CGFloat, in context: inout GraphicsContext) {
        func disc(_ radius: CGFloat) -> Path {
            Path(ellipseIn: CGRect(x: center.x - radius, y: center.y - radius, width: radius * 2, height: radius * 2))
        }
        context.drawLayer { layer in
            layer.clip(to: Self.head)
            layer.drawLayer { glow in
                glow.addFilter(.blur(radius: blur))
                glow.fill(disc(110), with: .color(Color(hex: 0xFFAA1F).opacity(0.6)))
            }
        }
        context.stroke(disc(84), with: .linearGradient(
            Gradient(colors: [Color(hex: 0xFFD973), Color(hex: 0x9B5D10)]),
            startPoint: CGPoint(x: center.x - 60, y: center.y - 82),
            endPoint: CGPoint(x: center.x + 60, y: center.y + 88)), lineWidth: 18)
        context.fill(disc(60), with: .radialGradient(
            Gradient(colors: [.white, Color(hex: 0xFFF1BE), Color(hex: 0xFFC23A)]),
            center: center, startRadius: 0, endRadius: 60))
    }

    private func drawMouth(in context: inout GraphicsContext) {
        let mouth = Path(roundedRect: CGRect(x: 442, y: 694, width: 176, height: 42), cornerRadius: 21, style: .continuous)
        context.fill(mouth, with: .linearGradient(
            Gradient(colors: [Color(hex: 0xF7BD40), Color(hex: 0x8A4F0C)]),
            startPoint: CGPoint(x: 442, y: 0), endPoint: CGPoint(x: 618, y: 0)))
    }

    /// Wide at the brow, narrower at the jaw.
    private static let head = Path { path in
        path.move(to: CGPoint(x: 512, y: 120))
        path.addCurve(to: CGPoint(x: 806, y: 430), control1: CGPoint(x: 700, y: 120), control2: CGPoint(x: 806, y: 250))
        path.addCurve(to: CGPoint(x: 690, y: 780), control1: CGPoint(x: 806, y: 590), control2: CGPoint(x: 752, y: 700))
        path.addCurve(to: CGPoint(x: 512, y: 852), control1: CGPoint(x: 648, y: 832), control2: CGPoint(x: 585, y: 852))
        path.addCurve(to: CGPoint(x: 334, y: 780), control1: CGPoint(x: 439, y: 852), control2: CGPoint(x: 376, y: 832))
        path.addCurve(to: CGPoint(x: 218, y: 430), control1: CGPoint(x: 272, y: 700), control2: CGPoint(x: 218, y: 590))
        path.addCurve(to: CGPoint(x: 512, y: 120), control1: CGPoint(x: 218, y: 250), control2: CGPoint(x: 324, y: 120))
    }
}

private extension Color {
    init(hex: UInt32) {
        self.init(.sRGB, red: Double(hex >> 16 & 255) / 255, green: Double(hex >> 8 & 255) / 255, blue: Double(hex & 255) / 255)
    }
}
