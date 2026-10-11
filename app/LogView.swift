import SwiftUI

struct LogView: View {
    let lines: [LogLine]
    @AppStorage(PrefKey.autoScroll) private var autoScroll = true
    @AppStorage(PrefKey.verboseLogs) private var verbose = false

    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("LOG")
                    .font(.eyebrow)
                    .tracking(1.7)
                    .textCase(.uppercase)
                    .foregroundStyle(Theme.mutedText)
                Spacer()
                Text("\(filtered.count) lines")
                    .font(.mono(11))
                    .foregroundStyle(Theme.muted)
                Button {
                    let text = filtered.map { $0.text }.joined(separator: "\n")
                    UIPasteboard.general.string = text
                    copied = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copied = false }
                } label: {
                    Image(systemName: copied ? "checkmark" : "doc.on.doc")
                        .font(.system(size: 13))
                        .foregroundStyle(copied ? Theme.ok : Theme.muted)
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 2) {
                        ForEach(filtered) { line in
                            LogLineRow(line: line).id(line.id)
                        }
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                }
                .onChange(of: lines.count) {
                    if autoScroll, let last = filtered.last {
                        withAnimation(.easeOut(duration: 0.15)) {
                            proxy.scrollTo(last.id, anchor: .bottom)
                        }
                    }
                }
            }
        }
        .card()
    }

    private var filtered: [LogLine] {
        verbose ? lines : lines.filter { !$0.text.hasPrefix("  ") }
    }
}

private struct LogLineRow: View {
    let line: LogLine

    var body: some View {
        HStack(alignment: .top, spacing: 6) {
            Text(line.timestamp, format: .dateTime.hour().minute().second())
                .font(.mono(10))
                .foregroundStyle(Theme.muted)
                .frame(width: 62, alignment: .leading)
            Text(line.text)
                .font(.mono(11))
                .foregroundStyle(color)
                .textSelection(.enabled)
        }
    }

    private var color: Color {
        let t = line.text
        if t.contains("FAIL") || t.contains("ERROR") { return Theme.errorText }
        if t.contains("VERIFIED") || t.contains("OK") || t.contains("ready") { return Theme.ok }
        if t.contains("WARN") { return Theme.warnText }
        return Theme.text
    }
}
