import Foundation

/// A small, lossless-for-what-it-supports Markdown model used by the note editor.
///
/// Supported: headings (#, ##, ###), bullet lists, numbered lists, task lists, block quotes,
/// fenced code blocks, embedded media (`![caption](path)` on a line of its own), and inline bold,
/// italic, strikethrough and code.
public struct MarkdownDocument: Equatable, Sendable {
    public var blocks: [MarkdownBlock]

    public init(blocks: [MarkdownBlock] = []) {
        self.blocks = blocks
    }
}

public struct MarkdownBlock: Equatable, Sendable {
    public enum Kind: Equatable, Sendable {
        case paragraph
        case heading(Int)
        case bullet
        case numbered
        case task(done: Bool)
        case quote
        case code
        /// A reference to another file, by path. The block's text is the caption.
        case embed(path: String)
    }

    public var kind: Kind
    public var runs: [MarkdownRun]

    public init(kind: Kind, runs: [MarkdownRun]) {
        self.kind = kind
        self.runs = runs
    }

    public init(_ kind: Kind, _ text: String) {
        self.kind = kind
        self.runs = text.isEmpty ? [] : [MarkdownRun(text)]
    }

    public var text: String { runs.map(\.text).joined() }
}

public struct MarkdownRun: Equatable, Sendable {
    public var text: String
    public var bold: Bool
    public var italic: Bool
    public var strike: Bool
    public var code: Bool

    public init(_ text: String, bold: Bool = false, italic: Bool = false, strike: Bool = false, code: Bool = false) {
        self.text = text
        self.bold = bold
        self.italic = italic
        self.strike = strike
        self.code = code
    }

    func sameStyle(as other: MarkdownRun) -> Bool {
        bold == other.bold && italic == other.italic && strike == other.strike && code == other.code
    }
}

public enum MarkdownCodec {
    // MARK: Parsing

    public static func parse(_ source: String) -> MarkdownDocument {
        var blocks: [MarkdownBlock] = []
        var codeLines: [String]?
        let lines = source.replacingOccurrences(of: "\r\n", with: "\n").components(separatedBy: "\n")

        for line in lines {
            if line.hasPrefix("```") {
                if let open = codeLines {
                    blocks.append(MarkdownBlock(.code, open.joined(separator: "\n")))
                    codeLines = nil
                } else {
                    codeLines = []
                }
                continue
            }
            if codeLines != nil {
                codeLines?.append(line)
                continue
            }
            blocks.append(parseLine(line))
        }
        if let open = codeLines {
            blocks.append(MarkdownBlock(.code, open.joined(separator: "\n")))
        }
        // A trailing newline in the file is not an extra empty paragraph.
        if blocks.count > 1, let last = blocks.last, last.kind == .paragraph, last.runs.isEmpty {
            blocks.removeLast()
        }
        return MarkdownDocument(blocks: blocks)
    }

    /// `![caption](path)` alone on a line. The path may be percent-encoded.
    private static func parseEmbed(_ line: String) -> MarkdownBlock? {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard trimmed.hasPrefix("!["), trimmed.hasSuffix(")"), let split = trimmed.range(of: "](") else { return nil }
        let caption = String(trimmed[trimmed.index(trimmed.startIndex, offsetBy: 2)..<split.lowerBound])
        let rawPath = String(trimmed[split.upperBound..<trimmed.index(before: trimmed.endIndex)])
        guard !rawPath.isEmpty, !caption.contains("]"), !rawPath.contains("(") else { return nil }
        // Only references to files are embeds; web addresses stay ordinary text.
        guard !rawPath.contains("://") else { return nil }
        return MarkdownBlock(.embed(path: rawPath.removingPercentEncoding ?? rawPath), caption)
    }

    private static func parseLine(_ line: String) -> MarkdownBlock {
        if let embed = parseEmbed(line) { return embed }
        for level in (1...3).reversed() {
            let marker = String(repeating: "#", count: level) + " "
            if line.hasPrefix(marker) {
                return MarkdownBlock(kind: .heading(level), runs: parseInline(String(line.dropFirst(marker.count))))
            }
        }
        for (marker, done) in [("- [ ] ", false), ("- [x] ", true), ("- [X] ", true), ("* [ ] ", false), ("* [x] ", true)] {
            if line.hasPrefix(marker) {
                return MarkdownBlock(kind: .task(done: done), runs: parseInline(String(line.dropFirst(marker.count))))
            }
        }
        for marker in ["- ", "* ", "+ "] where line.hasPrefix(marker) {
            return MarkdownBlock(kind: .bullet, runs: parseInline(String(line.dropFirst(2))))
        }
        if line.hasPrefix("> ") {
            return MarkdownBlock(kind: .quote, runs: parseInline(String(line.dropFirst(2))))
        }
        if line == ">" { return MarkdownBlock(kind: .quote, runs: []) }
        let digits = line.prefix { $0.isASCII && $0.isNumber }
        if !digits.isEmpty, digits.count <= 9 {
            let rest = line.dropFirst(digits.count)
            if rest.hasPrefix(". ") || rest.hasPrefix(") ") {
                return MarkdownBlock(kind: .numbered, runs: parseInline(String(rest.dropFirst(2))))
            }
        }
        return MarkdownBlock(kind: .paragraph, runs: parseInline(line))
    }

    /// Splits a line into styled runs. Unmatched markers are kept as literal text.
    static func parseInline(_ text: String) -> [MarkdownRun] {
        let chars = Array(text)
        var runs: [MarkdownRun] = []
        var buffer = ""
        var bold = false, italic = false, strike = false
        var i = 0

        func flush(code: Bool = false) {
            guard !buffer.isEmpty else { return }
            append(MarkdownRun(buffer, bold: bold, italic: italic, strike: strike, code: code), to: &runs)
            buffer = ""
        }
        func hasCloser(_ marker: [Character], from start: Int) -> Bool {
            guard start < chars.count else { return false }
            var j = start
            while j + marker.count <= chars.count {
                if chars[j] == "\\" { j += 2; continue }
                if Array(chars[j..<(j + marker.count)]) == marker {
                    // The closing marker must follow content, not whitespace.
                    return j > start && !chars[j - 1].isWhitespace
                }
                j += 1
            }
            return false
        }
        func matches(_ marker: [Character]) -> Bool {
            i + marker.count <= chars.count && Array(chars[i..<(i + marker.count)]) == marker
        }
        func isWordChar(_ index: Int) -> Bool {
            index >= 0 && index < chars.count && (chars[index].isLetter || chars[index].isNumber)
        }

        while i < chars.count {
            let c = chars[i]
            if c == "\\", i + 1 < chars.count, "\\`*_~#>-+[]().!".contains(chars[i + 1]) {
                buffer.append(chars[i + 1])
                i += 2
                continue
            }
            if c == "`" {
                if let close = chars[(i + 1)...].firstIndex(of: "`"), close > i + 1 {
                    flush()
                    buffer = String(chars[(i + 1)..<close])
                    flush(code: true)
                    i = close + 1
                    continue
                }
            }
            if matches(["*", "*"]) || matches(["_", "_"]) {
                let marker = [c, c]
                if bold {
                    flush(); bold = false; i += 2; continue
                } else if i + 2 < chars.count, !chars[i + 2].isWhitespace, hasCloser(marker, from: i + 2) {
                    flush(); bold = true; i += 2; continue
                }
            }
            if matches(["~", "~"]) {
                if strike {
                    flush(); strike = false; i += 2; continue
                } else if i + 2 < chars.count, !chars[i + 2].isWhitespace, hasCloser(["~", "~"], from: i + 2) {
                    flush(); strike = true; i += 2; continue
                }
            }
            if c == "*" || c == "_" {
                // Underscores inside words (snake_case) are literal.
                let intraword = c == "_" && isWordChar(i - 1) && isWordChar(i + 1)
                if !intraword {
                    if italic {
                        flush(); italic = false; i += 1; continue
                    } else if i + 1 < chars.count, !chars[i + 1].isWhitespace, chars[i + 1] != c,
                              hasCloser([c], from: i + 1) {
                        flush(); italic = true; i += 1; continue
                    }
                }
            }
            buffer.append(c)
            i += 1
        }
        flush()
        return runs
    }

    private static func append(_ run: MarkdownRun, to runs: inout [MarkdownRun]) {
        if let last = runs.last, last.sameStyle(as: run) {
            runs[runs.count - 1].text += run.text
        } else {
            runs.append(run)
        }
    }

    // MARK: Serialising

    public static func serialize(_ document: MarkdownDocument) -> String {
        var lines: [String] = []
        var number = 0
        for block in document.blocks {
            if block.kind == .numbered { number += 1 } else { number = 0 }
            switch block.kind {
            case .paragraph:
                lines.append(serializeInline(block.runs, escapeLineStart: true))
            case .heading(let level):
                lines.append(String(repeating: "#", count: min(3, max(1, level))) + " " + serializeInline(block.runs))
            case .bullet:
                lines.append("- " + serializeInline(block.runs))
            case .numbered:
                lines.append("\(number). " + serializeInline(block.runs))
            case .task(let done):
                lines.append((done ? "- [x] " : "- [ ] ") + serializeInline(block.runs))
            case .quote:
                lines.append("> " + serializeInline(block.runs))
            case .code:
                lines.append("```")
                lines.append(block.text)
                lines.append("```")
            case .embed(let path):
                var allowed = CharacterSet.urlPathAllowed
                allowed.remove(charactersIn: "()")
                let encoded = path.addingPercentEncoding(withAllowedCharacters: allowed) ?? path
                let caption = block.text.replacingOccurrences(of: "]", with: "")
                lines.append("![\(caption)](\(encoded))")
            }
        }
        return lines.joined(separator: "\n") + "\n"
    }

    static func serializeInline(_ runs: [MarkdownRun], escapeLineStart: Bool = false) -> String {
        var output = ""
        for run in runs where !run.text.isEmpty {
            if run.code {
                output += "`" + run.text.replacingOccurrences(of: "`", with: "'") + "`"
                continue
            }
            // Markers must hug the text, so surrounding whitespace stays outside them.
            let leading = String(run.text.prefix { $0.isWhitespace })
            let trailing = String(run.text.reversed().prefix { $0.isWhitespace }.reversed())
            let coreStart = run.text.index(run.text.startIndex, offsetBy: leading.count)
            let coreEnd = run.text.index(run.text.endIndex, offsetBy: -trailing.count)
            guard coreStart < coreEnd else {
                output += run.text
                continue
            }
            var marker = ""
            if run.bold { marker += "**" }
            if run.italic { marker += "*" }
            if run.strike { marker += "~~" }
            let closing = String(marker.reversed())
            output += leading + marker + escape(String(run.text[coreStart..<coreEnd])) + closing + trailing
        }
        if escapeLineStart { output = escapeBlockMarker(output) }
        return output
    }

    private static func escape(_ text: String) -> String {
        var result = ""
        for c in text {
            if "\\`*_~".contains(c) { result.append("\\") }
            result.append(c)
        }
        return result
    }

    /// Keeps a plain paragraph from being read back as a heading, list item or quote.
    private static func escapeBlockMarker(_ line: String) -> String {
        for marker in ["# ", "## ", "### ", "- ", "+ ", "> ", "```", "!["] where line.hasPrefix(marker) {
            return "\\" + line
        }
        let digits = line.prefix { $0.isASCII && $0.isNumber }
        if !digits.isEmpty {
            let rest = line.dropFirst(digits.count)
            if rest.hasPrefix(". ") || rest.hasPrefix(") ") {
                return String(digits) + "\\" + rest
            }
        }
        return line
    }
}
