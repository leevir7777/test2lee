// CI only. Classify the disposable signed client's own on-screen windows.
// Never publish pixels or text or request permissions on the user's Mac.
import AppKit
import ApplicationServices
import ScreenCaptureKit
import Security
import Vision

@main struct LoginEvidence {
    private static func normalized(_ label: String) -> String {
        label.lowercased().components(separatedBy: CharacterSet.alphanumerics.inverted).joined()
    }

    private static let buttonKinds: [String: String] = {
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
        return controls
    }()

    // The runner requests en-US. Match standalone labels, allowing for
    // punctuation, OCR spacing and an icon next to a provider button.
    // Never join evidence from separate windows or from different frames.
    private static func classify(_ lines: [String]) -> String {
        let labels = lines.map(normalized).filter { !$0.isEmpty }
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
        var controls = buttonKinds
        // "Sign in" alone is a heading. An arbitrary mention of "email"
        // in instructions or a policy notice is not a second control.
        for field in ["enteryouremail", "enteryouremailaddress", "emailaddress", "workemailaddress"] {
            controls[field] = "email-field"
        }
        var seen = [(kind: String, rows: Range<Int>)]()
        var heading = false
        for i in labels.indices {
            for end in (i + 1)...min(labels.count, i + 4) {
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

    private struct ProbeFailure: Error {
        let stage: String
        let code: Int
    }

    @MainActor private static func inspect(_ window: SCWindow) async throws -> String {
        let filter = SCContentFilter(desktopIndependentWindow: window)
        let config = SCStreamConfiguration()
        let scale: CGFloat = min(2.0, 2048.0 / max(window.frame.width, window.frame.height))
        config.width = max(1, Int(window.frame.width * scale))
        config.height = max(1, Int(window.frame.height * scale))
        config.showsCursor = false
        let image: CGImage
        do {
            image = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: config)
        } catch {
            throw ProbeFailure(stage: "capture", code: (error as NSError).code)
        }
        // Hosted VMs may have no usable accelerator. Keep both passes on CPU.
        for accurate in [true, false] {
            let request = VNRecognizeTextRequest()
            request.usesCPUOnly = true
            request.recognitionLanguages = ["en-US"]
            request.recognitionLevel = accurate ? .accurate : .fast
            request.usesLanguageCorrection = accurate
            do {
                try VNImageRequestHandler(cgImage: image, options: [:]).perform([request])
                if accurate && request.results?.isEmpty != false { continue }
                return classify((request.results ?? []).compactMap { $0.topCandidates(1).first?.string })
            } catch {
                if !accurate { throw ProbeFailure(stage: "vision", code: (error as NSError).code) }
            }
        }
        return "other-content"
    }

    // Read-only fallback on preauthorized runners. The Go harness checks
    // the signed image and process generation before and after this probe.
    // Never inspect editable fields, text values, sheets, menus or dialogs.
    @MainActor private static func axButtons(_ app: NSRunningApplication, _ pid: pid_t) -> String {
        guard AXIsProcessTrusted() else { return "denied" }
        guard !app.isTerminated, !app.isHidden, app.processIdentifier == pid,
              app.bundleIdentifier == "com.anthropic.claudefordesktop" else { return "empty" }
        let until = ProcessInfo.processInfo.systemUptime + 3.0
        func read(_ element: AXUIElement, _ key: String) -> CFTypeRef? {
            var owner: pid_t = 0
            guard ProcessInfo.processInfo.systemUptime < until, !app.isTerminated,
                  AXUIElementGetPid(element, &owner) == .success, owner == pid else { return nil }
            var result: CFTypeRef?
            guard AXUIElementCopyAttributeValue(element, key as CFString, &result) == .success else { return nil }
            return result
        }
        let client = AXUIElementCreateApplication(pid)
        guard let windows = read(client, "AXWindows") as? [AXUIElement] else { return "failed" }
        for window in windows.prefix(6) {
            guard read(window, "AXRole") as? String == "AXWindow",
                  read(window, "AXSubrole") as? String == "AXStandardWindow",
                  read(window, "AXMinimized") as? Bool == false else { continue }
            var actions = Set<String>()
            var pending = [window]
            var index = 0
            while index < pending.count {
                if ProcessInfo.processInfo.systemUptime >= until { return "timeout" }
                let node = pending[index]
                index += 1
                guard let role = read(node, "AXRole") as? String else { continue }
                switch role {
                case "AXButton", "AXLink":
                    let title = (read(node, "AXTitle") as? String) ?? ""
                    let label = title.isEmpty ? ((read(node, "AXDescription") as? String) ?? "") : title
                    if let kind = buttonKinds[normalized(label)] {
                        actions.insert(kind)
                        if actions.count >= 2 && !app.isTerminated { return "login-controls-ax" }
                    }
                case "AXWindow", "AXWebArea", "AXScrollArea", "AXGroup", "AXSplitGroup",
                     "AXList", "AXRow", "AXCell", "AXLayoutArea", "AXGenericElement":
                    if role == "AXWindow" && index != 1 { continue }
                    if pending.count < 240, let children = read(node, "AXChildren") as? [AXUIElement] {
                        let room = 240 - pending.count
                        pending.append(contentsOf: children.prefix(room))
                    }
                default:
                    continue
                }
            }
        }
        return ProcessInfo.processInfo.systemUptime >= until ? "timeout" : "empty"
    }

    // Only on an explicitly selected disposable runner with no account
    // data. Keep just the latest encrypted native window per signed PID.
    @MainActor private static func sealForReview(_ file: URL, _ app: NSRunningApplication, _ root: String) {
        let fm = FileManager.default, temp = URL(fileURLWithPath:root)
        let cert = temp.appendingPathComponent("frame-recipient.pem")
        let out = temp.appendingPathComponent("review-frames")
        guard fm.fileExists(atPath:cert.path), fm.fileExists(atPath:out.path), !app.isTerminated,
              app.bundleIdentifier == "com.anthropic.claudefordesktop" else { return }
        let sealed = file.deletingLastPathComponent().appendingPathComponent("sealed.p7m")
        let tool = Process()
        let brew = "/opt/homebrew/opt/openssl@3/bin/openssl"
        tool.executableURL = URL(fileURLWithPath:fm.isExecutableFile(atPath:brew) ? brew : "/usr/bin/openssl")
        tool.arguments = ["smime","-encrypt","-aes256","-binary","-in",file.path,
                          "-outform","DER","-out",sealed.path,cert.path]
        tool.standardOutput = FileHandle.nullDevice
        tool.standardError = FileHandle.nullDevice
        do {
            try tool.run()
            tool.waitUntilExit()
            guard tool.terminationStatus == 0, !app.isTerminated else {return}
            let dest = out.appendingPathComponent("app-\(app.processIdentifier).p7m")
            try Data(contentsOf:sealed).write(to:dest,options:.atomic)
        } catch { return }
    }

    // Only the public, English "Get started" welcome screen of a fresh app.
    // No actions on sign-in controls, web pages or sheets. Require the
    // exact verified window to be topmost at the button immediately before use.
    @MainActor private static func welcome(_ window: SCWindow, _ app: NSRunningApplication,
                                         _ text: String, _ file: URL) -> String {
        guard ["arm-home-store","arm-compat-store"].contains(ProcessInfo.processInfo.environment["GITHUB_REF_NAME"] ?? ""),
              window.frame.width == 600, window.frame.height == 600,
              app.isActive, !app.isHidden, !app.isTerminated,
              let imageBytes = try? Data(contentsOf:file),
              let bitmap = NSBitmapImageRep(data:imageBytes), let full = bitmap.cgImage,
              full.width == full.height, [600,1200].contains(full.width)
              else { return "welcome-not-target" }
        let page = normalized(text)
        guard (page.contains("claudeformac") || page.contains("fastestwaytotalkwithclaude")),
              !page.contains("google"), !page.contains("email"), !page.contains("signin")
              else { return "welcome-not-title" }
        let scale = CGFloat(full.width) / 600
        let area = CGRect(x:230*scale,y:517*scale,width:140*scale,height:30*scale)
        guard let label = full.cropping(to:area),
              let canvas = CGContext(data:nil,width:560,height:120,bitsPerComponent:8,bytesPerRow:560,
                                     space:CGColorSpaceCreateDeviceGray(),bitmapInfo:CGImageAlphaInfo.none.rawValue) else {return "welcome-unreadable"}
        canvas.interpolationQuality = .high
        canvas.draw(label, in:CGRect(x:0,y:0,width:560,height:120))
        guard let raw = canvas.data?.assumingMemoryBound(to:UInt8.self) else {return "welcome-unreadable"}
        for i in 0..<(560*120) {raw[i] = 255 - raw[i]}
        guard let crop = canvas.makeImage(),
              let png = NSBitmapImageRep(cgImage:crop).representation(using:.png,properties:[:]) else {return "welcome-unreadable"}
        let input=Pipe(), out=Pipe(), tool=Process()
        tool.executableURL=URL(fileURLWithPath:"/opt/homebrew/bin/tesseract")
        tool.arguments=["stdin","stdout","-l","eng","--psm","7"]
        tool.standardInput=input
        tool.standardOutput=out
        tool.standardError=FileHandle.nullDevice
        do {
            try tool.run()
            try input.fileHandleForWriting.write(contentsOf:png)
            try input.fileHandleForWriting.close()
        } catch {return "welcome-unreadable"}
        let data=out.fileHandleForReading.readDataToEndOfFile()
        tool.waitUntilExit()
        guard tool.terminationStatus == 0, let word=String(data:data,encoding:.utf8),
              normalized(word)=="getstarted" else {return "welcome-unreadable"}
        // NSWorkspace.frontmostApplication is stale without a pumping run
        // loop, and the Process Manager front-process API is unavailable in
        // Swift. Gate the click on the exact window instead: the topmost
        // on-screen window at the button must be this 600x600 welcome window.
        // The signed client can briefly yield foreground to its own helpers
        // on a headless runner, so retry the verified gate without ever
        // relaxing the exact-window requirement.
        enum GateFault {
            case none
            case notOnScreen
            case covered(layer: Int)
            case mismatch
        }
        func gateFault(_ point: CGPoint, _ gate: CGRect) -> GateFault {
            guard !app.isTerminated, app.isActive, !app.isHidden,
                  let stack = CGWindowListCopyWindowInfo([.optionOnScreenOnly,.excludeDesktopElements],kCGNullWindowID) as? [[String:Any]] else {return .notOnScreen}
            let target = window.windowID
            var sawTarget = false
            for item in stack {
                if (item[kCGWindowNumber as String] as? NSNumber)?.uint32Value == target { sawTarget = true }
                guard let raw = item[kCGWindowBounds as String] as? NSDictionary,
                      let position = CGRect(dictionaryRepresentation:raw as CFDictionary),
                      position.contains(point) else {continue}
                guard (item[kCGWindowNumber as String] as? NSNumber)?.uint32Value == target else {
                    return .covered(layer: (item[kCGWindowLayer as String] as? NSNumber)?.intValue ?? -1)
                }
                return position == gate &&
                       (item[kCGWindowOwnerPID as String] as? NSNumber)?.int32Value == app.processIdentifier ? .none : .mismatch
            }
            return sawTarget ? .mismatch : .notOnScreen
        }
        // Report the failing gate stage with a safe code (no pixels, titles,
        // paths, OCR text or arguments) so a hosted run can show exactly which
        // of access, app state, bounds or topmost-window is blocking the click.
        var lastReason = "not-active"
        for _ in 0..<12 {
            guard CGPreflightPostEventAccess() else { lastReason = "not-access"; Thread.sleep(forTimeInterval: 0.4); continue }
            guard !app.isTerminated, app.isActive, !app.isHidden else { lastReason = "not-state"; Thread.sleep(forTimeInterval: 0.4); continue }
            // Bring the verified window forward before gating the click. This
            // is a benign activation of the already-running signed client; it
            // never touches sign-in controls, web content or other apps.
            _ = app.activate(options: [.activateAllWindows])
            Thread.sleep(forTimeInterval: 0.25)
            guard let list = CGWindowListCopyWindowInfo(.optionIncludingWindow, window.windowID) as? [[String: Any]],
                  let row = list.first, (row[kCGWindowOwnerPID as String] as? NSNumber)?.int32Value == app.processIdentifier,
                  let bounds = row[kCGWindowBounds as String] as? NSDictionary,
                  let gate = CGRect(dictionaryRepresentation: bounds as CFDictionary), gate == window.frame
                  else { lastReason = "not-bounds"; Thread.sleep(forTimeInterval: 0.4); continue }
            let point = CGPoint(x: gate.midX, y: gate.minY + 532)
            switch gateFault(point, gate) {
            case .none: break
            case .notOnScreen: lastReason = "not-onscreen"; Thread.sleep(forTimeInterval: 0.4); continue
            case .covered(let layer): lastReason = "not-covered-" + String(layer); Thread.sleep(forTimeInterval: 0.4); continue
            case .mismatch: lastReason = "not-obstructed"; Thread.sleep(forTimeInterval: 0.4); continue
            }
            guard let source = CGEventSource(stateID: .combinedSessionState),
                  let move = CGEvent(mouseEventSource: source, mouseType: .mouseMoved, mouseCursorPosition: point, mouseButton: .left),
                  let down = CGEvent(mouseEventSource: source, mouseType: .leftMouseDown, mouseCursorPosition: point, mouseButton: .left),
                  let up = CGEvent(mouseEventSource: source, mouseType: .leftMouseUp, mouseCursorPosition: point, mouseButton: .left)
                  else { lastReason = "not-obstructed"; Thread.sleep(forTimeInterval: 0.4); continue }
            move.post(tap: .cgSessionEventTap)
            Thread.sleep(forTimeInterval: 0.15)
            switch gateFault(point, gate) {
            case .none: break
            case .notOnScreen: lastReason = "not-onscreen"; Thread.sleep(forTimeInterval: 0.4); continue
            case .covered(let layer): lastReason = "not-covered-" + String(layer); Thread.sleep(forTimeInterval: 0.4); continue
            case .mismatch: lastReason = "not-obstructed"; Thread.sleep(forTimeInterval: 0.4); continue
            }
            down.setIntegerValueField(.mouseEventClickState, value: 1)
            up.setIntegerValueField(.mouseEventClickState, value: 1)
            down.post(tap: .cgSessionEventTap)
            Thread.sleep(forTimeInterval: 0.08)
            up.post(tap: .cgSessionEventTap)
            return "welcome-requested"
        }
        return "welcome-" + lastReason
    }

    // Read a captured frame through Tesseract, optionally inverting it first.
    // The signed client renders light text on a dark canvas; the inverted
    // grayscale pass is what makes those controls legible to OCR. Never read
    // pixels from a live window here, only the job-local PNG already captured.
    @MainActor private static func ocrText(_ file: URL, _ psm: String, invert: Bool) -> String? {
        guard let imageBytes = try? Data(contentsOf: file),
              let bitmap = NSBitmapImageRep(data: imageBytes), let full = bitmap.cgImage else { return nil }
        let source: CGImage
        if invert {
            guard let canvas = CGContext(data: nil, width: full.width, height: full.height,
                                         bitsPerComponent: 8, bytesPerRow: full.width,
                                         space: CGColorSpaceCreateDeviceGray(),
                                         bitmapInfo: CGImageAlphaInfo.none.rawValue) else { return nil }
            canvas.interpolationQuality = .high
            canvas.draw(full, in: CGRect(x: 0, y: 0, width: full.width, height: full.height))
            guard let raw = canvas.data?.assumingMemoryBound(to: UInt8.self) else { return nil }
            for i in 0..<(full.width * full.height) { raw[i] = 255 - raw[i] }
            guard let inverted = canvas.makeImage() else { return nil }
            source = inverted
        } else {
            source = full
        }
        guard let png = NSBitmapImageRep(cgImage: source).representation(using: .png, properties: [:]) else { return nil }
        let input = Pipe(), out = Pipe(), tool = Process()
        tool.executableURL = URL(fileURLWithPath: "/opt/homebrew/bin/tesseract")
        tool.arguments = ["stdin", "stdout", "-l", "eng", "--psm", psm]
        tool.standardInput = input
        tool.standardOutput = out
        tool.standardError = FileHandle.nullDevice
        do {
            try tool.run()
            try input.fileHandleForWriting.write(contentsOf: png)
            try input.fileHandleForWriting.close()
        } catch { return nil }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        tool.waitUntilExit()
        guard tool.terminationStatus == 0, data.count <= 65536, let text = String(data: data, encoding: .utf8) else { return nil }
        return text
    }

    // CI-only second implementation for virtual machines where the in-process
    // graphics frameworks terminate before returning a result. Request just
    // the verified window. Use a private, job-local directory, never an
    // artifact. Remove the frame before parsing the local OCR output.
    @MainActor private static func checkFrame(_ window: SCWindow, _ app: NSRunningApplication) -> String {
        let fm = FileManager.default
        guard let tmp = ProcessInfo.processInfo.environment["RUNNER_TEMP"], tmp.hasPrefix("/"),
              CGPreflightScreenCaptureAccess(), !app.isTerminated, window.windowID != 0,
              window.owningApplication?.processID == app.processIdentifier, window.isOnScreen,
              window.owningApplication?.bundleIdentifier == "com.anthropic.claudefordesktop",
              window.windowLayer == 0, window.frame.width >= 240, window.frame.height >= 160
              else { return "no-window" }
        let dir = URL(fileURLWithPath:tmp).appendingPathComponent("lee-frame-" + UUID().uuidString)
        do {
            try fm.createDirectory(at: dir, withIntermediateDirectories: false, attributes:[.posixPermissions:0o700])
            defer { try? fm.removeItem(at:dir) }
            let file = dir.appendingPathComponent("client.png")
            let snap = Process()
            snap.executableURL = URL(fileURLWithPath:"/usr/sbin/screencapture")
            snap.arguments = ["-x", "-o", "-l", String(window.windowID), "-t", "png", file.path]
            snap.standardOutput = FileHandle.nullDevice
            snap.standardError = FileHandle.nullDevice
            try snap.run()
            snap.waitUntilExit()
            guard snap.terminationStatus == 0, !app.isTerminated, fm.fileExists(atPath:file.path) else {
                return "unavailable-local-capture"
            }
            let raw = ocrText(file, "11", invert: false)
            sealForReview(file,app,tmp)
            guard !app.isTerminated else { return "unavailable-local-ocr" }
            if CommandLine.arguments.last == "welcome" {
                guard let text = raw else { return "unavailable-local-ocr" }
                return welcome(window,app,text,file)
            }
            // Two independent reads of the same frame must never be joined into
            // one text stream, or a label could be assembled across passes.
            // Classify each pass and merge the stronger verdict instead.
            let inverted = ocrText(file, "11", invert: true)
            let results = [raw, inverted].compactMap { $0 }.map { classify($0.components(separatedBy: .newlines)) }
            guard !results.isEmpty else { return "unavailable-local-ocr" }
            for label in ["login-controls", "error-content", "welcome-content", "sign-in-heading"] where results.contains(label) {
                return label
            }
            return "other-content"
        } catch { return "unavailable-local-tool" }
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
        let stateOnly = args.last == "state"
        guard args.count >= 2, let pid = Int32(args[1]), pid > 1,
              let app = NSRunningApplication(processIdentifier: pid),
              app.bundleIdentifier == "com.anthropic.claudefordesktop", !app.isTerminated else {
            print(stateOnly ? "unavailable" : "unavailable-identity-0-ax-failed")
            return
        }
        // Never forward an NSError description, OCR string or AX label.
        // No request for either capture or accessibility permission.
        func reportFailure(_ failure: ProbeFailure) {
            if stateOnly { print("unavailable"); return }
            let ax = axButtons(app, pid)
            print(ax == "login-controls-ax" ? ax : "unavailable-\(failure.stage)-\(failure.code)-ax-\(ax)")
        }
        if args.last == "buttons" {
            let state = axButtons(app,pid)
            print(state == "login-controls-ax" ? state : "unavailable-ax-" + state)
            return
        }
        guard CGPreflightScreenCaptureAccess() else {
            reportFailure(ProbeFailure(stage: "access", code: 0))
            return
        }
        do {
            let content = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: false)
            let mine = content.windows.filter { $0.owningApplication?.processID == pid }
            if stateOnly {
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
            if (args.last == "frame" || args.last == "welcome"), let main = eligible.first {
                print(checkFrame(main,app))
                return
            }
            // Inspect one client window at a time within the runner's
            // timeout. A disappearing secondary window is not a page.
            var results = Set<String>()
            var failure: ProbeFailure?
            for window in eligible.prefix(6) {
                guard !app.isTerminated else { print("no-window"); return }
                do {
                    let category = try await inspect(window)
                    results.insert(category)
                } catch let e as ProbeFailure {
                    if failure == nil || e.stage == "vision" { failure = e }
                } catch {
                    failure = ProbeFailure(stage: "capture", code: (error as NSError).code)
                }
            }
            guard !app.isTerminated else { print("no-window"); return }
            // A visible error takes precedence over controls behind it.
            let order = ["error-content", "login-controls", "welcome-content"]
            if let known = order.first(where: { results.contains($0) }) {
                print(known)
            } else if let failure = failure {
                reportFailure(failure)
            } else if axButtons(app, pid) == "login-controls-ax" {
                print("login-controls-ax")
            } else {
                print(results.contains("sign-in-heading") ? "sign-in-heading" : "other-content")
            }
        } catch {
            reportFailure(ProbeFailure(stage: "list", code: (error as NSError).code))
        }
    }
}
