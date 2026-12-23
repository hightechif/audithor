// Share extension of the deliberately insecure fixture app.
import Alamofire
import UIKit

@objc(ShareViewController)
final class ShareViewController: UIViewController {
    private let uploadURL = "http://ext.fixture-insecure.com/upload"

    override func viewDidLoad() {
        super.viewDidLoad()
        Session().request(Request(url: uploadURL, method: .post))
    }
}
