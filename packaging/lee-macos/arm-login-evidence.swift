// CI only. Classify the disposable signed client's own on-screen windows.
// Never store pixels or text or request permissions on the user's Mac.
import AppKit
import ScreenCaptureKit
import Security
import Vision

@main struct LoginEvidence {
    // The runner requests en-US. Match standalone labels, allowing for
    // punctuation, OCR spacing and an icon next to a provider button.
    // Never join evidence from separate windows or from different frames.
    private static func classify(_ lines: [String]) -> String {
        let labels = lines.map {
            $0.lowercased().components(separatedBy: CharacterSet.alphanumerics.inverted).joined()
        }.filter { !$0.isEmpty }
        let page = labels.joined()
        let failures = [
            "unabletoconnect", "couldnotconnect", "couldntconnect", "cannotconnect",
            "unabletoload", "couldntload", "failedto", "networkerror", "somethingwentwrong",
            "accessdenied", "connectiontimedout", "youreoffline", "temporarilyunavailable",
            "notavailabletonewusers", "notavailableinyour", "errinternetdisconnected",
            "errproxyconnectionfailed", "errtunnelconnectionfailed", "errconnectionrefused"
        ]
        if failures.contains(where: { page.contains($0) }) { return "error-content" }

        // A label can be split into two adjacent Vision observations.
        var controls = [String: String]()
        for provider in ["google", "apple", "microsoft", "sso", "email"] {
            for verb in ["continuewith", "signinwith", "loginwith", "signupwith"] {
                let label = verb + provider
                controls[label] = provider
                if provider == "google" { controls["g" + label] = provider }
            }
        }
        controls["continuewithemailaddress"] = "email"
        controls["sendloginlink"] = "email"
        // "Sign in" alone is a heading. An arbitrary mention of "email"
        // in instructions or a policy notice is not a second control.
        for field in ["enteryouremail", "enteryouremailaddress", "emailaddress", "workemailaddress"] {
            controls[field] = "email-field"
        }
        var seen = [(kind: String, rows: Range<Int>)]()
        var heading = false
        for i in labels.indices {
            for end in (i + 1)...min(labels.count, i + 2) {
                let label = labels[i..<end].joined()
                if label == "signin" || label == "login" { heading = true }
                guard let kind = controls[label] else { continue }
                // Two parts of one split label must never count twice.
                let rows = i..<end
                if seen.contains(where: { $0.kind != kind && !$0.rows.overlaps(rows) }) {
                    return "login-controls"
                }
                seen.append((kind, rows))
            }
        }
        if page.contains("getstarted") || page.contains("welcometoclaude") ||
            page.contains("welcomebacktoclaude") || page.contains("startusingclaude") {
            return "welcome-content"
        }
        if !seen.isEmpty || heading ||
            page.contains("signintoclaude") || page.contains("logintoclaude") {
            return "sign-in-heading"
        }
        return "other-content"
    }

    @MainActor private static func inspect(_ window: SCWindow) async throws -> String {
        let filter = SCContentFilter(desktopIndependentWindow: window)
        let config = SCStreamConfiguration()
        let scale: CGFloat = min(2.0, 2048.0 / max(window.frame.width, window.frame.height))
        config.width = max(1, Int(window.frame.width * scale))
        config.height = max(1, Int(window.frame.height * scale))
        config.showsCursor = false
        let image = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: config)
        let request = VNRecognizeTextRequest()
        request.recognitionLanguages = ["en-US"]
        request.recognitionLevel = .accurate
        try VNImageRequestHandler(cgImage: image, options: [:]).perform([request])
        return classify((request.results ?? []).compactMap { $0.topCandidates(1).first?.string })
    }

    static func main() async {
        let env = ProcessInfo.processInfo.environment
        guard env["GITHUB_ACTIONS"] == "true", env["RUNNER_ENVIRONMENT"] == "github-hosted" else {return}
        let args = CommandLine.arguments
        if args.last == "authorization-state" {
            guard CGPreflightScreenCaptureAccess() else { print("unavailable"); return }
            do {
                let screen = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
                let prompt = screen.windows.contains { $0.isOnScreen &&
                    ["com.apple.SecurityAgent", "com.apple.security.agent"].contains($0.owningApplication?.bundleIdentifier ?? "") }
                print(prompt ? "present" : "absent")
            } catch { print("unavailable") }
            return
        }
        if args.last == "default-store-state" {
            // Query lock state only. Do not open, search or read any items.
            var store: SecKeychain?
            var status: SecKeychainStatus = 0
            guard SecKeychainCopyDefault(&store) == errSecSuccess, let store = store,
                  SecKeychainGetStatus(store, &status) == errSecSuccess else {print("unknown");return}
            print(status & SecKeychainStatus(kSecUnlockStateStatus) != 0 ? "available" : "locked")
            return
        }
        if args.count == 6 && args[1] == "launch" {
            let url = URL(fileURLWithPath: args[2], isDirectory: true)
            guard Bundle(url:url)?.bundleIdentifier == "com.anthropic.claudefordesktop",
                let home = env["HOME"], home.hasPrefix("/private/tmp/"),
                let proxy = env["HTTPS_PROXY"], proxy.hasPrefix("http://127.0.0.1:"),
                args[3] == "--user-data-dir=" + home + "/user-data",
                args[4] == "--proxy-server=" + proxy, args[5] == "--lang=en-US" else {return}
            let config = NSWorkspace.OpenConfiguration()
            config.createsNewApplicationInstance = true
            config.activates = true
            config.addsToRecentItems = false
            config.arguments = Array(args.dropFirst(3))
            let names = Set(["HOME","PATH","LANG","LC_ALL","HTTP_PROXY","HTTPS_PROXY","http_proxy","https_proxy","TMPDIR","TZ"])
            config.environment = env.filter {names.contains($0.key)}
            do {
                let client = try await NSWorkspace.shared.openApplication(at:url,configuration:config)
                guard client.bundleURL?.standardizedFileURL == url.standardizedFileURL,
                      client.bundleIdentifier == "com.anthropic.claudefordesktop" else {return}
                print(client.processIdentifier)
            } catch {print("launch-failed")}
            return
        }
        if args.last == "paths", let home = env["HOME"] {
            let fm = FileManager.default
            let support = fm.urls(for:.applicationSupportDirectory,in:.userDomainMask).first?.path
            let cache = fm.urls(for:.cachesDirectory,in:.userDomainMask).first?.path
            let base = home + "/"
            print("paths home=\(NSHomeDirectory() == home) support=\(support?.hasPrefix(base) == true) cache=\(cache?.hasPrefix(base) == true)")
            return
        }
        guard CommandLine.arguments.count >= 2, let pid = Int32(CommandLine.arguments[1]),
              let app = NSRunningApplication(processIdentifier: pid),
              app.bundleIdentifier == "com.anthropic.claudefordesktop",
              CGPreflightScreenCaptureAccess() else { print("unavailable"); return }
        do {
            let content = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: false)
            let mine = content.windows.filter { $0.owningApplication?.processID == pid }
            if CommandLine.arguments.last == "state" {
                let visible = Set(content.windows.compactMap { $0.isOnScreen ? $0.owningApplication?.bundleIdentifier : nil })
                let auth = !visible.isDisjoint(with: ["com.apple.SecurityAgent","com.apple.security.agent"])
                let services = visible.contains("com.apple.CoreServicesUIAgent")
                let notice = visible.contains("com.apple.UserNotificationCenter")
                print("state started=\(app.isFinishedLaunching) active=\(app.isActive) hidden=\(app.isHidden) all=\(mine.count) shown=\(mine.filter{$0.isOnScreen}.count) authorization=\(auth) services=\(services) notification=\(notice)")
                return
            }
            let eligible = mine.filter {
                $0.owningApplication?.bundleIdentifier == "com.anthropic.claudefordesktop" &&
                $0.isOnScreen && $0.windowLayer == 0 && !$0.frame.isEmpty &&
                $0.frame.width.isFinite && $0.frame.height.isFinite
            }.sorted { $0.frame.width * $0.frame.height > $1.frame.width * $1.frame.height }
            guard !eligible.isEmpty, !app.isTerminated else { print("no-window"); return }
            // Inspect one client window at a time within the runner's
            // timeout. A disappearing secondary window is not a page.
            var results = Set<String>()
            for window in eligible.prefix(6) {
                guard !app.isTerminated else { print("no-window"); return }
                do {
                    let category = try await inspect(window)
                    results.insert(category)
                } catch {
                    results.insert("unavailable")
                }
            }
            guard !app.isTerminated else { print("no-window"); return }
            // A visible error takes precedence over controls behind it.
            let order = ["error-content", "login-controls", "welcome-content",
                         "sign-in-heading", "other-content", "unavailable"]
            print(order.first(where: { results.contains($0) }) ?? "unavailable")
        } catch { print("unavailable") }
    }
}
