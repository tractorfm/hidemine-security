import Foundation

/// A dot on the combination grid. `x` is the column, `y` the row, both zero-based from the top-left.
public struct GridPoint: Hashable, Sendable {
    public let x: Int
    public let y: Int

    public init(x: Int, y: Int) {
        self.x = x
        self.y = y
    }

    public init?(index: Int) {
        guard index >= 0, index < Combination.gridSize * Combination.gridSize else { return nil }
        self.init(x: index % Combination.gridSize, y: index / Combination.gridSize)
    }

    public var index: Int { y * Combination.gridSize + x }

    var isInBounds: Bool {
        x >= 0 && y >= 0 && x < Combination.gridSize && y < Combination.gridSize
    }
}

/// A secret combination: an ordered sequence of tapped dots forming a broken line.
///
/// Rules:
/// - at least three taps,
/// - at least one change of direction,
/// - the line may cross itself and revisit dots, but no two segments may overlap
///   (share more than a single point), which also rules out doubling back.
///
/// The tap sequence itself is the secret: `A → C` and `A → B → C` are different combinations
/// even when `B` lies on the straight line between `A` and `C`.
public struct Combination: Equatable, Sendable {
    public static let gridSize = 5
    public static let minimumPoints = 3
    public static let maximumPoints = 40

    public enum AppendError: Error, Equatable {
        case outOfBounds
        case repeatsLastPoint
        case overlapsExistingSegment
        case tooLong
    }

    public private(set) var points: [GridPoint] = []

    public init() {}

    /// Builds a combination from dot indices (row-major, 0...24). Returns nil if any rule is broken on the way.
    public init?(indices: [Int]) {
        for index in indices {
            guard let point = GridPoint(index: index), append(point) == nil else { return nil }
        }
    }

    public var isEmpty: Bool { points.isEmpty }
    public var count: Int { points.count }

    public func validateAppend(_ point: GridPoint) -> AppendError? {
        guard point.isInBounds else { return .outOfBounds }
        guard let last = points.last else { return nil }
        if last == point { return .repeatsLastPoint }
        if points.count >= Combination.maximumPoints { return .tooLong }
        for i in 0..<(points.count - 1) where Combination.segmentsOverlap(points[i], points[i + 1], last, point) {
            return .overlapsExistingSegment
        }
        return nil
    }

    /// Appends a dot. Returns nil on success or the rule that rejected the tap.
    @discardableResult
    public mutating func append(_ point: GridPoint) -> AppendError? {
        if let error = validateAppend(point) { return error }
        points.append(point)
        return nil
    }

    public mutating func removeLast() {
        if !points.isEmpty { points.removeLast() }
    }

    public mutating func removeAll() {
        points.removeAll()
    }

    /// Number of times the line changes direction between consecutive segments.
    public var directionChanges: Int {
        guard points.count >= 3 else { return 0 }
        var changes = 0
        for i in 1..<(points.count - 1) {
            let a = Combination.direction(points[i - 1], points[i])
            let b = Combination.direction(points[i], points[i + 1])
            if a != b { changes += 1 }
        }
        return changes
    }

    /// True when the combination satisfies every rule and can be used as a key.
    public var isComplete: Bool {
        points.count >= Combination.minimumPoints && directionChanges >= 1
    }

    /// Number of places where non-adjacent segments cross or touch.
    public var selfIntersections: Int {
        guard points.count >= 4 else { return 0 }
        var total = 0
        for i in 0..<(points.count - 1) {
            for j in (i + 2)..<max(i + 2, points.count - 1) where j < points.count - 1 {
                if Combination.segmentsIntersect(points[i], points[i + 1], points[j], points[j + 1]) {
                    total += 1
                }
            }
        }
        return total
    }

    /// Canonical byte encoding fed to the key derivation function.
    public var keyMaterial: Data {
        Data(points.map { UInt8($0.index) })
    }

    // MARK: Geometry

    /// Direction of a segment reduced to its smallest integer step.
    static func direction(_ a: GridPoint, _ b: GridPoint) -> GridPoint {
        let dx = b.x - a.x
        let dy = b.y - a.y
        let divisor = max(1, gcd(abs(dx), abs(dy)))
        return GridPoint(x: dx / divisor, y: dy / divisor)
    }

    private static func gcd(_ a: Int, _ b: Int) -> Int {
        var (a, b) = (a, b)
        while b != 0 { (a, b) = (b, a % b) }
        return a
    }

    private static func cross(_ o: GridPoint, _ a: GridPoint, _ b: GridPoint) -> Int {
        (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x)
    }

    /// True when two segments are collinear and share more than a single point.
    static func segmentsOverlap(_ a: GridPoint, _ b: GridPoint, _ c: GridPoint, _ d: GridPoint) -> Bool {
        guard cross(a, b, c) == 0, cross(a, b, d) == 0 else { return false }
        let dx = b.x - a.x
        let dy = b.y - a.y
        // Project everything on the first segment; it spans [0, |ab|^2].
        func t(_ p: GridPoint) -> Int { (p.x - a.x) * dx + (p.y - a.y) * dy }
        let length = dx * dx + dy * dy
        let lo = min(t(c), t(d))
        let hi = max(t(c), t(d))
        return max(0, lo) < min(length, hi)
    }

    /// True when two segments share at least one point.
    static func segmentsIntersect(_ a: GridPoint, _ b: GridPoint, _ c: GridPoint, _ d: GridPoint) -> Bool {
        func sign(_ v: Int) -> Int { v > 0 ? 1 : (v < 0 ? -1 : 0) }
        func onSegment(_ p: GridPoint, _ q: GridPoint, _ r: GridPoint) -> Bool {
            min(p.x, q.x) <= r.x && r.x <= max(p.x, q.x) && min(p.y, q.y) <= r.y && r.y <= max(p.y, q.y)
        }
        let d1 = sign(cross(c, d, a))
        let d2 = sign(cross(c, d, b))
        let d3 = sign(cross(a, b, c))
        let d4 = sign(cross(a, b, d))
        if d1 != d2 && d3 != d4 { return true }
        if d1 == 0 && onSegment(c, d, a) { return true }
        if d2 == 0 && onSegment(c, d, b) { return true }
        if d3 == 0 && onSegment(a, b, c) { return true }
        if d4 == 0 && onSegment(a, b, d) { return true }
        return false
    }
}

// MARK: - Strength estimation

/// A rough estimate of how hard a combination is to guess.
///
/// The estimate models an attacker who tries short, corner-anchored, neighbour-to-neighbour
/// shapes first (the way people usually draw unlock patterns) before anything else.
public struct CombinationStrength: Equatable, Sendable {
    public enum Level: Int, Comparable, Sendable {
        case tooShort, weak, fair, good, strong

        public static func < (lhs: Level, rhs: Level) -> Bool { lhs.rawValue < rhs.rawValue }
    }

    public enum Hint: Equatable, Sendable {
        case addMorePoints
        case addTurns
        case skipDots
        case avoidCornerStart
        case crossTheLine
    }

    public let level: Level
    /// Estimated guessing entropy in bits.
    public let bits: Double
    public let hints: [Hint]

    public init(combination: Combination) {
        let points = combination.points
        guard combination.isComplete, let first = points.first else {
            level = .tooShort
            bits = 0
            hints = [points.count < Combination.minimumPoints ? .addMorePoints : .addTurns]
            return
        }

        let last = Combination.gridSize - 1
        let startsInCorner = (first.x == 0 || first.x == last) && (first.y == 0 || first.y == last)
        var estimate = startsInCorner ? 2.0 : 4.64

        var jumps = 0
        var previousDirection: GridPoint?
        var visited: Set<GridPoint> = [first]
        for i in 1..<points.count {
            let from = points[i - 1]
            let to = points[i]
            let direction = Combination.direction(from, to)
            let reach = max(abs(to.x - from.x), abs(to.y - from.y))
            let isNeighbour = reach == 1
            let isStraightLine = direction.x == 0 || direction.y == 0 || abs(direction.x) == abs(direction.y)

            var step: Double
            if isNeighbour {
                step = 3.0
            } else if isStraightLine {
                step = 3.8
                jumps += 1
            } else {
                step = 4.58
                jumps += 1
            }
            if let previousDirection, previousDirection == direction {
                step = isNeighbour ? 1.0 : 1.6
            }
            if !visited.insert(to).inserted { step += 0.5 }
            estimate += step
            previousDirection = direction
        }

        let turns = combination.directionChanges
        let crossings = combination.selfIntersections
        estimate += min(2.0, Double(crossings) * 0.7)

        bits = estimate
        switch estimate {
        case ..<15: level = .weak
        case ..<21: level = .fair
        case ..<28: level = .good
        default: level = .strong
        }

        var suggestions: [Hint] = []
        if level < .strong {
            if points.count < 6 { suggestions.append(.addMorePoints) }
            if jumps == 0 { suggestions.append(.skipDots) }
            if turns < 3 { suggestions.append(.addTurns) }
            if startsInCorner { suggestions.append(.avoidCornerStart) }
            if crossings == 0 && points.count >= 5 { suggestions.append(.crossTheLine) }
        }
        hints = suggestions
    }
}
