// Stub standing in for the real Alamofire so its symbols show up in the binary.
public enum HTTPMethod: String {
    case get = "GET"
    case post = "POST"
}

public struct Request {
    public let url: String
    public let method: HTTPMethod

    public init(url: String, method: HTTPMethod) {
        self.url = url
        self.method = method
    }
}

public final class Session {
    public private(set) var sent: [String] = []

    public init() {}

    public func request(_ request: Request) {
        sent.append("\(request.method.rawValue) \(request.url)")
    }
}
