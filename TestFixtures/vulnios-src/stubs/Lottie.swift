// Stub standing in for the real Lottie so its symbols show up in the binary.
public struct Animation {
    public let name: String

    public init(name: String) {
        self.name = name
    }
}

public final class AnimationView {
    public private(set) var isPlaying = false
    public let animation: Animation

    public init(animation: Animation) {
        self.animation = animation
    }

    public func play() {
        isPlaying = true
    }
}
