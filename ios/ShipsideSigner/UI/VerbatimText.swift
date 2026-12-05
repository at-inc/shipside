import SwiftUI
import UIKit

/// Plain text wrapped at character boundaries with no hyphenation. SwiftUI's `Text` may insert
/// hyphens when it wraps a long token, which would make a digest, URL or builder id look
/// different from its real value; a `UILabel` with `.byCharWrapping` never adds characters.
struct VerbatimText: UIViewRepresentable {
    let text: String
    var mono = false
    var style: UIFont.TextStyle = .callout

    func makeUIView(context: Context) -> UILabel {
        let label = UILabel()
        label.numberOfLines = 0
        label.lineBreakMode = .byCharWrapping
        label.adjustsFontForContentSizeCategory = true
        label.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        label.isAccessibilityElement = true
        return label
    }

    func updateUIView(_ label: UILabel, context: Context) {
        let base = UIFont.preferredFont(forTextStyle: style)
        label.font = mono ? UIFont.monospacedSystemFont(ofSize: base.pointSize, weight: .regular) : base
        label.textColor = .label
        label.text = text
        label.accessibilityLabel = text
    }

    func sizeThatFits(_ proposal: ProposedViewSize, uiView: UILabel, context: Context) -> CGSize? {
        let width = proposal.width ?? UIScreen.main.bounds.width
        let size = uiView.sizeThatFits(CGSize(width: width, height: .greatestFiniteMagnitude))
        return CGSize(width: width, height: ceil(size.height))
    }
}
