// CI only. Classify the disposable signed client's own on-screen window.
// Never store pixels or text or request permissions on the user's Mac.
import AppKit
import ScreenCaptureKit
import Vision

@main struct LoginEvidence {
    static func main() async {
        let env = ProcessInfo.processInfo.environment
        guard env["GITHUB_ACTIONS"] == "true", env["RUNNER_ENVIRONMENT"] == "github-hosted",
              CommandLine.arguments.count >= 2, let pid = Int32(CommandLine.arguments[1]),
              let app = NSRunningApplication(processIdentifier: pid),
              app.bundleIdentifier == "com.anthropic.claudefordesktop",
              CGPreflightScreenCaptureAccess() else { print("unavailable"); return }
        do {
            let content = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: false)
            let mine = content.windows.filter { $0.owningApplication?.processID == pid }
            if CommandLine.arguments.last == "state" {
                let auth = content.windows.contains { $0.isOnScreen &&
                    ["com.apple.SecurityAgent","com.apple.security.agent","com.apple.CoreServicesUIAgent","com.apple.UserNotificationCenter"].contains($0.owningApplication?.bundleIdentifier ?? "") }
                print("state started=\(app.isFinishedLaunching) active=\(app.isActive) hidden=\(app.isHidden) all=\(mine.count) shown=\(mine.filter{$0.isOnScreen}.count) system-prompt=\(auth)")
                return
            }
            let eligible = mine.filter { $0.isOnScreen &&
                $0.windowLayer == 0 && $0.frame.width >= 240 && $0.frame.height >= 160 }
            guard let window = eligible.max(by: { $0.frame.width * $0.frame.height < $1.frame.width * $1.frame.height }),
                  !app.isTerminated else { print("no-window"); return }
            let filter = SCContentFilter(desktopIndependentWindow: window)
            let config = SCStreamConfiguration()
            config.width = Int(window.frame.width * 1.5)
            config.height = Int(window.frame.height * 1.5)
            config.showsCursor = false
            let image = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: config)
            let request = VNRecognizeTextRequest()
            request.recognitionLanguages = ["en-US"]
            request.recognitionLevel = .accurate
            try VNImageRequestHandler(cgImage: image, options: [:]).perform([request])
            let text = (request.results ?? []).compactMap { $0.topCandidates(1).first?.string.lowercased() }.joined(separator: " ")
            if ["unable to connect", "failed to", "network error", "something went wrong", "access denied"].contains(where: {text.contains($0)}) {
                print("error-content")
            } else if text.contains("continue with google") && (text.contains("email") || text.contains("sign in")) ||
                      text.contains("continue with email") && text.contains("sign in") {
                print("login-controls")
            } else if text.contains("get started") || text.contains("welcome to claude") {
                print("welcome-content")
            } else if text.contains("sign in") || text.contains("log in") {
                print("sign-in-heading")
            } else {
                print("other-content")
            }
        } catch { print("unavailable") }
    }
}
