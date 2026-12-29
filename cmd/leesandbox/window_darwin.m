//go:build darwin && cgo

// AppKit is intentionally isolated from the portable backend. Only the
// initial thread owns windows, menus, dialogs and the ephemeral WebKit store.
#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>
#import <QuartzCore/QuartzCore.h>
#include <stdio.h>
#include <sys/stat.h>
#include <string.h>
#include "window_darwin.h"
#include "_cgo_export.h"

@interface LeeWorkbench : NSObject <NSApplicationDelegate, NSWindowDelegate,
                                      WKNavigationDelegate, WKDownloadDelegate>
@property(retain) NSWindow *window;
@property(retain) WKWebView *web;
@property(retain) NSStatusItem *status;
@property(retain) NSView *progress;
@property(retain) NSView *recovery;
@property(retain) NSButton *retry;
@property(retain) WKNavigation *pending;
@property(retain) NSTextField *statusText;
@property(copy) NSString *page;
@property(copy) NSString *script;
@property(copy) NSString *rules;
@property(copy) NSString *cookie;
@property(copy) NSString *ruleName;
@property(assign) BOOL smoke, english, ready, stopping, ending, requesting;
@property(assign) NSUInteger epoch, smokeStage;
@property(assign) NSTimeInterval lastRestart;
@property(assign) int result;
- (void)focus:(id)sender;
- (void)finish:(int)code;
- (void)requestClose:(BOOL)explicitQuit;
- (void)trackLoad:(WKNavigation *)navigation;
- (void)reloadWorkbench:(id)sender;
- (void)showRecovery;
- (void)smokeAfterAuthentication;
- (void)smokeCancelPicker;
- (void)smokeAwaitPanel:(NSOpenPanel *)panel deadline:(NSTimeInterval)deadline;
- (void)smokeAwaitRecovery:(NSTimeInterval)deadline;
@end

static LeeWorkbench *host;
static NSString *leeString(const char *s) {
    return s ? ([NSString stringWithUTF8String:s] ?: @"") : @"";
}
static NSString *label(NSString *zh, NSString *en) {
    return host.english ? en : zh;
}
static void activateWorkbench(void) {
#if __MAC_OS_X_VERSION_MAX_ALLOWED >= 140000
    if (@available(macOS 14.0, *)) {
        [NSApp activate];
        return;
    }
#endif
    [[NSRunningApplication currentApplication] activateWithOptions:0];
}
static void showNotice(NSString *title, NSString *body) {
    NSAlert *alert = [[[NSAlert alloc] init] autorelease];
    alert.messageText = title;
    alert.informativeText = body;
    [alert addButtonWithTitle:label(@"确定", @"OK")];
    [alert runModal];
}

// Both the native picker and the isolated GUI check use the same controls
// and selection decoder. No URL is read for Cancel, Abort or a smoke run.
static NSOpenPanel *leeMountPanel(void) {
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.canChooseFiles = NO;
    panel.canChooseDirectories = YES;
    panel.allowsMultipleSelection = NO;
    panel.resolvesAliases = NO;
    panel.canCreateDirectories = NO;
    panel.showsHiddenFiles = NO;
    panel.treatsFilePackagesAsDirectories = NO;
    panel.prompt = label(@"选择目录", @"Choose Folder");
    panel.message = label(@"选择要共享的项目目录", @"Choose the project folder to share");
    return panel;
}

static int leeMountResult(NSOpenPanel *panel, NSModalResponse response, char **value) {
    if (response == NSModalResponseCancel) return 0;
    if (response != NSModalResponseOK || !host || host.smoke || !host.ready ||
        host.ending || host.stopping || !value) return -1;
    NSURL *url = panel.URL;
    if (!url.isFileURL || !url.path.isAbsolutePath) return -1;
    const char *path = url.fileSystemRepresentation;
    if (!path) return -1;
    *value = strdup(path);
    return *value ? 1 : -1;
}

@implementation LeeWorkbench

- (void)focus:(id)sender {
    if (self.ending) return;
    if ([NSApp isHidden]) [NSApp unhide:nil];
    activateWorkbench();
    if (self.window.isMiniaturized) [self.window deminiaturize:nil];
    [self.window makeKeyAndOrderFront:nil];
}

- (void)finish:(int)code {
    if (self.ending) return;
    self.ending = YES;
    self.result = code;
    [self.web stopLoading];
    [self.web.configuration.userContentController removeAllUserScripts];
    self.web.navigationDelegate = nil;
    self.pending = nil;
    if (self.status) [[NSStatusBar systemStatusBar] removeStatusItem:self.status];
    [self.window orderOut:nil];
    [NSApp stop:nil];
    [NSApp postEvent:[NSEvent otherEventWithType:NSEventTypeApplicationDefined
                                          location:NSZeroPoint modifierFlags:0 timestamp:0
                                      windowNumber:0 context:nil subtype:0 data1:0 data2:0]
              atStart:YES];
}

- (void)addItem:(NSMenu *)menu title:(NSString *)title action:(SEL)sel key:(NSString *)key {
    NSMenuItem *item = [menu addItemWithTitle:title action:sel keyEquivalent:key];
    item.target = self;
}
- (void)installMenus {
    NSMenu *main = [[[NSMenu alloc] init] autorelease];
    NSMenu *app = [[[NSMenu alloc] initWithTitle:@"Lee Sandbox"] autorelease];
    [main addItemWithTitle:@"Lee Sandbox" action:NULL keyEquivalent:@""].submenu = app;
    [self addItem:app title:label(@"显示工作台",@"Show Workbench") action:@selector(focus:) key:@""];
    [app addItemWithTitle:label(@"隐藏 Lee Sandbox",@"Hide Lee Sandbox")
                  action:@selector(hide:) keyEquivalent:@"h"];
    [app addItem:[NSMenuItem separatorItem]];
    [self addItem:app title:label(@"退出 Lee Sandbox",@"Quit Lee Sandbox")
           action:@selector(quit:) key:@"q"];
    NSMenu *edit = [[[NSMenu alloc] initWithTitle:label(@"编辑",@"Edit")] autorelease];
    [main addItemWithTitle:edit.title action:NULL keyEquivalent:@""].submenu = edit;
    [edit addItemWithTitle:label(@"撤销",@"Undo") action:@selector(undo:) keyEquivalent:@"z"];
    [edit addItemWithTitle:label(@"重做",@"Redo") action:@selector(redo:) keyEquivalent:@"Z"];
    [edit addItem:[NSMenuItem separatorItem]];
    [edit addItemWithTitle:label(@"剪切",@"Cut") action:@selector(cut:) keyEquivalent:@"x"];
    [edit addItemWithTitle:label(@"复制",@"Copy") action:@selector(copy:) keyEquivalent:@"c"];
    [edit addItemWithTitle:label(@"粘贴",@"Paste") action:@selector(paste:) keyEquivalent:@"v"];
    [edit addItemWithTitle:label(@"全选",@"Select All") action:@selector(selectAll:) keyEquivalent:@"a"];
    NSMenu *window = [[[NSMenu alloc] initWithTitle:label(@"窗口",@"Window")] autorelease];
    [main addItemWithTitle:window.title action:NULL keyEquivalent:@""].submenu = window;
    [window addItemWithTitle:label(@"最小化",@"Minimize") action:@selector(performMiniaturize:) keyEquivalent:@"m"];
    [window addItemWithTitle:label(@"关闭窗口",@"Close Window") action:@selector(performClose:) keyEquivalent:@"w"];
    NSApp.mainMenu = main;

    self.status = [[NSStatusBar systemStatusBar] statusItemWithLength:NSSquareStatusItemLength];
    NSImage *icon = [[NSApp.applicationIconImage copy] autorelease];
    icon.size = NSMakeSize(18,18);
    self.status.button.image = icon;
    self.status.button.toolTip = @"Lee Sandbox";
    NSMenu *menu = [[[NSMenu alloc] init] autorelease];
    [self addItem:menu title:label(@"显示工作台",@"Show Workbench") action:@selector(focus:) key:@""];
    [menu addItem:[NSMenuItem separatorItem]];
    [self addItem:menu title:label(@"退出并停止",@"Quit and Stop") action:@selector(quit:) key:@""];
    self.status.menu = menu;
}

- (void)applicationDidFinishLaunching:(NSNotification *)note {
    [self installMenus];
    NSRect bounds = NSScreen.mainScreen.visibleFrame;
    CGFloat w = MIN(1440, NSWidth(bounds) * .94), h = MIN(940, NSHeight(bounds) * .9);
    NSWindowStyleMask style = NSWindowStyleMaskTitled | NSWindowStyleMaskResizable |
                              NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable;
    self.window = [[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,w,h)
                                              styleMask:style backing:NSBackingStoreBuffered
                                                  defer:NO] autorelease];
    self.window.title = @"Lee Sandbox";
    self.window.releasedWhenClosed = NO;
    self.window.delegate = self;
    self.window.contentMinSize = NSMakeSize(MIN(820,w),MIN(520,h));
    [self.window center];
    if (!self.smoke) [self.window setFrameAutosaveName:@"LeeWorkbench"];
    [self focus:nil];

    // All requests, including script, CSS, frames and redirects, must be
    // filtered before the first cookie or load is submitted to WebKit.
    WKContentRuleListStore *store = [WKContentRuleListStore defaultStore];
    [store compileContentRuleListForIdentifier:self.ruleName encodedContentRuleList:self.rules
                             completionHandler:^(WKContentRuleList *list, NSError *error) {
        if (self.ending) return;
        if (error || !list) { [self finish:2]; return; }
        WKWebViewConfiguration *config = [[[WKWebViewConfiguration alloc] init] autorelease];
        config.websiteDataStore = [WKWebsiteDataStore nonPersistentDataStore];
        config.preferences.javaScriptCanOpenWindowsAutomatically = NO;
        [config.userContentController addContentRuleList:list];
        WKUserScript *bootstrap = [[[WKUserScript alloc] initWithSource:self.script
                                                          injectionTime:WKUserScriptInjectionTimeAtDocumentStart
                                                       forMainFrameOnly:YES] autorelease];
        [config.userContentController addUserScript:bootstrap];
        self.web = [[[WKWebView alloc] initWithFrame:self.window.contentView.bounds
                                     configuration:config] autorelease];
        self.web.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
        self.web.navigationDelegate = self;
        self.web.hidden = YES;
        self.web.allowsBackForwardNavigationGestures = NO;
        if (@available(macOS 13.3, *)) self.web.inspectable = NO;
        [self.window.contentView addSubview:self.web positioned:NSWindowBelow relativeTo:nil];
        NSURL *url = [NSURL URLWithString:self.page];
        NSHTTPCookie *cookie = [NSHTTPCookie cookiesWithResponseHeaderFields:
                                  @{@"Set-Cookie":self.cookie} forURL:url].firstObject;
        self.cookie = nil;
        self.script = nil;
        // A version-0 session cookie can omit the optional Discard flag.
        // Require no expiry and always use the nonpersistent store above.
        if (!cookie || !cookie.isHTTPOnly || ![cookie.domain isEqual:@"127.0.0.1"] ||
            cookie.expiresDate != nil || ![cookie.path isEqual:@"/"]) { [self finish:3]; return; }
        [config.websiteDataStore.httpCookieStore setCookie:cookie completionHandler:^{
            if (!self.ending) [self reloadWorkbench:nil];
        }];
    }];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 25*NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        if (!self.epoch && !self.ending && !self.stopping) [self finish:4];
    });
}

// Only reload the pinned local origin. A failed navigation must not discard
// a live workbench, bypass client shutdown, or expose an unauthenticated page.
- (void)reloadWorkbench:(id)sender {
    if (self.ending || self.stopping || !self.web) return;
    self.pending = nil;
    [self.web stopLoading];
    NSURL *url = [NSURL URLWithString:self.page];
    [self trackLoad:[self.web loadRequest:[NSURLRequest requestWithURL:url
                                cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:15]]];
}
- (void)trackLoad:(WKNavigation *)navigation {
    if (!navigation) { [self showRecovery]; return; }
    self.ready = NO;
    self.web.hidden = YES;
    self.retry.enabled = NO;
    self.epoch++;
    self.pending = navigation;
    NSUInteger epoch = self.epoch;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 20*NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        if (!self.ending && self.epoch == epoch && !self.ready) [self showRecovery];
    });
}
- (void)webView:(WKWebView *)webView didStartProvisionalNavigation:(WKNavigation *)navigation {
    // The shared workbench also initiates reloads from JavaScript.
    if (!self.ending && self.ready && !self.pending) [self trackLoad:navigation];
}

- (void)showRecovery {
    if (self.ending) return;
    if (self.smoke && self.smokeStage != 1) { [self finish:5]; return; }
    self.epoch++;
    self.pending = nil;
    self.ready = NO;
    self.web.hidden = YES;
    [self.web stopLoading];
    if (self.recovery) {
        self.retry.enabled = YES;
        return;
    }
    NSTextField *message = [NSTextField labelWithString:label(@"工作台连接中断", @"Workbench disconnected")];
    message.font = [NSFont boldSystemFontOfSize:18];
    NSTextField *hint = [NSTextField labelWithString:label(@"重新连接不会重启沙箱。", @"Reconnecting keeps your sandboxes running.")];
    hint.textColor = NSColor.secondaryLabelColor;
    self.retry = [NSButton buttonWithTitle:label(@"重新连接", @"Reconnect") target:self action:@selector(reloadWorkbench:)];
    NSButton *exit = [NSButton buttonWithTitle:label(@"退出并停止", @"Quit and Stop") target:self action:@selector(quit:)];
    NSStackView *buttons = [NSStackView stackViewWithViews:@[self.retry, exit]];
    NSStackView *stack = [NSStackView stackViewWithViews:@[message, hint, buttons]];
    stack.orientation = NSUserInterfaceLayoutOrientationVertical;
    stack.alignment = NSLayoutAttributeCenterX;
    stack.spacing = 12;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    self.recovery = stack;
    [self.window.contentView addSubview:stack positioned:NSWindowBelow relativeTo:self.progress];
    [NSLayoutConstraint activateConstraints:@[
        [stack.centerXAnchor constraintEqualToAnchor:self.window.contentView.centerXAnchor],
        [stack.centerYAnchor constraintEqualToAnchor:self.window.contentView.centerYAnchor]
    ]];
}

- (BOOL)allowedURL:(NSURL *)url {
    return [url.absoluteString isEqual:self.page] ||
           [url.absoluteString hasPrefix:[self.page stringByAppendingString:@"#"]];
}
- (void)webView:(WKWebView *)view decidePolicyForNavigationAction:(WKNavigationAction *)action
  decisionHandler:(void (^)(WKNavigationActionPolicy))reply {
    if (action.shouldPerformDownload && action.sourceFrame.isMainFrame &&
        [self allowedURL:action.sourceFrame.request.URL] &&
        [action.request.URL.absoluteString hasPrefix:[@"blob:" stringByAppendingString:self.page]]) {
        reply(WKNavigationActionPolicyDownload);
        return;
    }
    BOOL allow = action.targetFrame.isMainFrame && [action.request.HTTPMethod isEqual:@"GET"] &&
                 [self allowedURL:action.request.URL];
    reply(allow ? WKNavigationActionPolicyAllow : WKNavigationActionPolicyCancel);
}
- (void)webView:(WKWebView *)view decidePolicyForNavigationResponse:(WKNavigationResponse *)response
 decisionHandler:(void (^)(WKNavigationResponsePolicy))reply {
    BOOL allow = response.isForMainFrame && [self allowedURL:response.response.URL] &&
                 [response.response.MIMEType isEqual:@"text/html"] &&
                 [response.response isKindOfClass:[NSHTTPURLResponse class]] &&
                 [(NSHTTPURLResponse *)response.response statusCode] == 200;
    reply(allow ? WKNavigationResponsePolicyAllow : WKNavigationResponsePolicyCancel);
}

- (void)webView:(WKWebView *)webView navigationAction:(WKNavigationAction *)action
    didBecomeDownload:(WKDownload *)download {
    download.delegate = self;
}
- (void)download:(WKDownload *)download decideDestinationUsingResponse:(NSURLResponse *)response
 suggestedFilename:(NSString *)suggestedFilename completionHandler:(void (^)(NSURL *))reply {
    if (self.stopping || self.ending ||
        ![download.originalRequest.URL.absoluteString hasPrefix:[@"blob:" stringByAppendingString:self.page]]) {
        reply(nil); return;
    }
    NSSavePanel *panel = [NSSavePanel savePanel];
    panel.nameFieldStringValue = suggestedFilename.lastPathComponent;
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result) {
        reply(result == NSModalResponseOK ? panel.URL : nil);
    }];
}
- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation {
    if (self.ending || !self.pending || self.pending != navigation) return;
    if (![self allowedURL:webView.URL]) { [self showRecovery]; return; }
    NSUInteger epoch = self.epoch;
    // Even a public version-marker page is HTML. Require the interactive
    // workbench, its script, and an authenticated round-trip before success.
    NSString *probe = @"if(!document.getElementById('brand-version') || "
                       "typeof apiHeaders!=='function' || !window.__leeDesktopKey) return false;"
                       "const r=await fetch('/api/prefs',{cache:'no-store',headers:apiHeaders()});"
                       "return r.ok && (r.headers.get('content-type')||'').includes('application/json');";
    [webView callAsyncJavaScript:probe arguments:@{} inFrame:nil inContentWorld:WKContentWorld.pageWorld
              completionHandler:^(id result, NSError *error) {
        if (self.ending || self.epoch != epoch || self.pending != navigation) return;
        if (error || ![result isEqual:@YES]) {[self showRecovery]; return;}
        self.pending = nil;
        [self.recovery removeFromSuperview];
        self.recovery = nil;
        self.retry = nil;
        self.ready=YES;
        self.web.hidden = self.stopping;
        if (self.smoke) [self smokeAfterAuthentication];
    }];
}
- (void)webView:(WKWebView *)webView didFailNavigation:(WKNavigation *)navigation withError:(NSError *)error {
    if (self.pending && navigation == self.pending) [self showRecovery];
}
- (void)webView:(WKWebView *)webView didFailProvisionalNavigation:(WKNavigation *)navigation withError:(NSError *)error {
    if (self.pending && navigation == self.pending) [self showRecovery];
}
- (void)webViewWebContentProcessDidTerminate:(WKWebView *)webView {
    if (self.ending) return;
    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    if (self.stopping || self.recovery || (self.lastRestart && now-self.lastRestart < 30)) {
        [self showRecovery];
        return;
    }
    self.lastRestart = now;
    [self reloadWorkbench:nil];
}

// Run in an isolated empty HOME only. Drive AppKit actions on the real window,
// keep the same status item and WebKit store, then exercise normal Go shutdown.
- (void)smokeAfterAuthentication {
    if (self.ending || self.stopping || !self.smoke) return;
    if (!self.status.button.image || self.status.menu.numberOfItems < 3 ||
        !self.window.isVisible || self.web.hidden || self.recovery) { [self finish:10]; return; }
    if (self.smokeStage == 0) {
        if (!leeSmokeClosePref(1)) { [self finish:11]; return; }
        self.smokeStage = 1;
        [self.window performClose:nil];
        if (self.window.isVisible || !self.status.button || self.stopping) { [self finish:12]; return; }
        NSMenu *menu = self.status.menu;
        NSMenuItem *show = [menu itemAtIndex:0];
        if (show.target != self || show.action != @selector(focus:)) { [self finish:13]; return; }
        [menu performActionForItemAtIndex:0];
        if (!self.window.isVisible || !self.status.button) { [self finish:14]; return; }
        [self smokeCancelPicker];
        return;
    }
    if (self.smokeStage != 2 || !leeSmokeClosePref(2)) { [self finish:16]; return; }
    self.smokeStage = 3;
    [self.window performClose:nil];
    if (!self.stopping || !self.progress || !self.web.hidden) [self finish:17];
}

// Only the empty temporary HOME accepted by Go can enter this state.
// Never call leeChooseMount on the main queue: it is a synchronous bridge
// for a background HTTP handler. Use a sheet and keep AppKit processing events.
- (void)smokeCancelPicker {
    if (!self.smoke || self.smokeStage != 1 || self.ending || self.stopping) return;
    self.smokeStage = 4;
    NSString *home = NSProcessInfo.processInfo.environment[@"HOME"];
    if (![home isAbsolutePath] || ![home.lastPathComponent hasPrefix:@"lee-wk-smoke-"] ||
        self.window.attachedSheet || NSApp.modalWindow) { [self finish:19]; return; }
    NSString *fixture = [home stringByAppendingPathComponent:@"PanelFixture"];
    const char *diskPath = fixture.fileSystemRepresentation;
    struct stat st;
    if (!diskPath || lstat(diskPath, &st) != 0 || !S_ISDIR(st.st_mode) ||
        (st.st_mode & 0777) != 0700) { [self finish:19]; return; }
    NSOpenPanel *panel = leeMountPanel();
    panel.directoryURL = [NSURL fileURLWithPath:fixture isDirectory:YES];
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response) {
        if (self.ending) return;
        char *value = NULL;
        if (self.smokeStage != 5 || response != NSModalResponseCancel ||
            leeMountResult(panel, response, &value) != 0 || value != NULL) {
            [self finish:20];
            return;
        }
        self.smokeStage = 6;
        dispatch_async(dispatch_get_main_queue(), ^{
            [self smokeAwaitRecovery:NSProcessInfo.processInfo.systemUptime + 5.0];
        });
    }];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 250*NSEC_PER_MSEC),dispatch_get_main_queue(),^{
        [self smokeAwaitPanel:panel deadline:NSProcessInfo.processInfo.systemUptime + 10.0];
    });
}

- (void)smokeAwaitPanel:(NSOpenPanel *)panel deadline:(NSTimeInterval)deadline {
    if (!self.smoke || self.ending || self.smokeStage != 4) return;
    if ((self.window.attachedSheet == panel || panel.sheetParent == self.window) && panel.isVisible) {
        self.smokeStage = 5;
        // Only cancel this exact picker. Never send keystrokes, global
        // dismissals, simulated approvals or actions to a permission prompt.
        [panel cancel:nil];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5*NSEC_PER_SEC),dispatch_get_main_queue(),^{
            if (!self.ending && self.smokeStage == 5) [self finish:21];
        });
        return;
    }
    if (NSProcessInfo.processInfo.systemUptime >= deadline) {
        [panel cancel:nil];
        [self finish:22];
        return;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100*NSEC_PER_MSEC),dispatch_get_main_queue(),^{
        [self smokeAwaitPanel:panel deadline:deadline];
    });
}

- (void)smokeAwaitRecovery:(NSTimeInterval)deadline {
    if (!self.smoke || self.ending || self.smokeStage != 6) return;
    if (self.window.attachedSheet || NSApp.modalWindow) {
        if (NSProcessInfo.processInfo.systemUptime >= deadline) { [self finish:23]; return; }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100*NSEC_PER_MSEC),dispatch_get_main_queue(),^{
            [self smokeAwaitRecovery:deadline];
        });
        return;
    }
    [self focus:nil];
    if (!self.ready || !self.window.isVisible || self.web.hidden || !self.status.button) { [self finish:24]; return; }
    puts("Lee Sandbox NSOpenPanel visible, cancelled and dismissed");
    fflush(stdout);
    // Exercise recovery and require a new authenticated request after Cancel.
    self.smokeStage = 1;
    [self showRecovery];
    if (!self.web.hidden || !self.retry.enabled || self.ready) { [self finish:15]; return; }
    self.smokeStage = 2;
    [self.retry performClick:nil];
}

- (void)requestClose:(BOOL)explicitQuit {
    if (self.ending || self.stopping || self.requesting || NSApp.modalWindow ||
        self.window.attachedSheet) return;
    if (self.smoke && (explicitQuit || (self.smokeStage != 1 && self.smokeStage != 3))) return;
    self.requesting = YES;
    int prefs = leeWindowPrefs();
    self.english = (prefs & 4) != 0;
    int mode = prefs & 3;
    if (self.smoke && mode != (self.smokeStage == 1 ? 1 : 2)) { self.requesting = NO; return; }
    BOOL remember = NO;
    if (!mode || explicitQuit) {
        [self focus:nil];
        NSAlert *alert = [[[NSAlert alloc] init] autorelease];
        alert.messageText = explicitQuit ? label(@"退出 Lee Sandbox？",@"Quit Lee Sandbox?") :
                                           label(@"关闭 Lee Sandbox？",@"Close Lee Sandbox?");
        alert.informativeText = label(@"请先保存工作。退出会停止 Lee 管理的浏览器、终端、桌面客户端和虚拟机。隐藏到菜单栏可保留当前会话。",
                                     @"Save your work first. Quitting stops Lee-managed browsers, terminals, desktop clients and virtual machines. Hide to keep the session active.");
        if (!explicitQuit) {
            [alert addButtonWithTitle:label(@"隐藏到菜单栏",@"Hide to Menu Bar")];
            alert.showsSuppressionButton = YES;
            alert.suppressionButton.title = label(@"记住选择，可在设置中更改",@"Remember my choice");
        }
        NSButton *cancel = [alert addButtonWithTitle:label(@"取消",@"Cancel")];
        cancel.keyEquivalent = @"\e";
        [alert addButtonWithTitle:label(@"退出并停止",@"Quit and Stop")];
        NSModalResponse choice = [alert runModal];
        remember = !explicitQuit && alert.suppressionButton.state == NSControlStateValueOn;
        mode = 0;
        if (!explicitQuit && choice == NSAlertFirstButtonReturn) mode = 1;
        if (choice == (explicitQuit ? NSAlertSecondButtonReturn : NSAlertThirdButtonReturn)) mode = 2;
    }
    self.requesting = NO;
    if (!mode) return;
    if (mode == 1) {
        leeWindowClose(mode, remember);
        [self.window orderOut:nil];
        return;
    }
    self.stopping = YES;
    [self focus:nil];
    self.progress = [[[NSView alloc] initWithFrame:self.window.contentView.bounds] autorelease];
    self.progress.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    self.progress.wantsLayer = YES;
    self.progress.layer.backgroundColor = [NSColor.windowBackgroundColor colorWithAlphaComponent:.97].CGColor;
    self.statusText = [NSTextField labelWithString:label(@"正在关闭工作台…",@"Closing workbench…")];
    self.statusText.alignment = NSTextAlignmentCenter;
    NSProgressIndicator *spinner = [[[NSProgressIndicator alloc] init] autorelease];
    spinner.style = NSProgressIndicatorStyleSpinning;
    spinner.indeterminate = YES;
    [spinner startAnimation:nil];
    NSStackView *stack = [NSStackView stackViewWithViews:@[spinner,self.statusText]];
    stack.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    stack.spacing = 14;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.progress addSubview:stack];
    [self.window.contentView addSubview:self.progress];
    [NSLayoutConstraint activateConstraints:@[
        [stack.centerXAnchor constraintEqualToAnchor:self.progress.centerXAnchor],
        [stack.centerYAnchor constraintEqualToAnchor:self.progress.centerYAnchor],
        [stack.widthAnchor constraintLessThanOrEqualToAnchor:self.progress.widthAnchor constant:-48]
    ]];
    self.web.hidden = YES;
    leeWindowClose(mode, remember);
}
- (BOOL)windowShouldClose:(NSWindow *)sender { [self requestClose:NO]; return NO; }
- (void)quit:(id)sender { [self requestClose:YES]; }
- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)app {
    [self requestClose:YES];
    return NSTerminateCancel;
}
- (BOOL)applicationShouldHandleReopen:(NSApplication *)app hasVisibleWindows:(BOOL)visible {
    [self focus:nil]; return YES;
}
@end

int leeWindowRun(const char *page, const char *script, const char *rules, const char *cookieName,
                 const char *cookieValue, int smoke, int english) {
    @autoreleasepool {
        if (![NSThread isMainThread]) return 1;
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
        host = [[LeeWorkbench alloc] init];
        host.result = 6;
        host.english = english != 0;
        host.smoke = smoke != 0;
        host.page = leeString(page);
        host.script = leeString(script);
        host.rules = leeString(rules);
        host.ruleName = @"LeeWorkbenchPrivateOrigin";
        host.cookie = [NSString stringWithFormat:@"%@=%@; Path=/; HttpOnly; SameSite=Lax",
                       leeString(cookieName), leeString(cookieValue)];
        NSApp.delegate = host;
        [NSApp run];
        int code = host.result;
        NSApp.delegate = nil;
        [host release];
        host = nil;
        return code;
    }
}

void leeBringForward(void) {
    dispatch_async(dispatch_get_main_queue(), ^{ [host focus:nil]; });
}
void leeStartupNotice(const char *text) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        activateWorkbench();
        showNotice(@"Lee Sandbox", leeString(text));
    }
}
int leeChooseMount(char **value) {
    if (!value || [NSThread isMainThread]) return -1;
    __block int result = -1;
    dispatch_sync(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            if (!host || host.ending || host.stopping || host.smoke || !host.ready ||
                host.requesting || NSApp.modalWindow || host.window.attachedSheet) return;
            [host focus:nil];
            NSOpenPanel *panel = leeMountPanel();
            result = leeMountResult(panel, [panel runModal], value);
        }
    });
    return result;
}
int leeDialog(const char *title, const char *text, const char *kind, const char *action,
              const char *initial, int english, char **value) {
    if ([NSThread isMainThread]) return -1;
    __block int result = -1;
    dispatch_sync(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            if (!host || host.ending || NSApp.modalWindow || host.window.attachedSheet) return;
            [host focus:nil];
            NSAlert *alert = [[[NSAlert alloc] init] autorelease];
            NSString *type = leeString(kind);
            BOOL notice = [type isEqual:@"notice"];
            BOOL secret = [type isEqual:@"secret"];
            BOOL wantsInput = secret || [type isEqual:@"input"];
            alert.messageText = leeString(title);
            NSString *description = leeString(text);
            BOOL extended = description.length > 520 || [description componentsSeparatedByString:@"\n"].count > 10;
            NSMutableArray *accessories = [NSMutableArray array];
            if (extended) {
                NSScrollView *scroll = [[[NSScrollView alloc] initWithFrame:NSMakeRect(0,0,460,185)] autorelease];
                scroll.hasVerticalScroller = YES;
                scroll.borderType = NSBezelBorder;
                NSTextView *detail = [[[NSTextView alloc] initWithFrame:scroll.contentView.bounds] autorelease];
                detail.editable = NO;
                detail.selectable = YES;
                detail.verticallyResizable = YES;
                detail.textContainer.widthTracksTextView = YES;
                detail.string = description;
                scroll.documentView = detail;
                [accessories addObject:scroll];
            } else {
                alert.informativeText = description;
            }
            NSTextField *input = nil;
            CGFloat width = extended ? 460 : 340;
            if (wantsInput) {
                input = [[[(secret ? [NSSecureTextField class] : [NSTextField class]) alloc]
                          initWithFrame:NSMakeRect(0,0,width,26)] autorelease];
                if (!secret) input.stringValue = leeString(initial);
                [accessories addObject:input];
            }
            if (accessories.count) {
                CGFloat height = (extended ? 185 : 0) + (wantsInput ? 26 : 0) + (extended && wantsInput ? 8 : 0);
                NSView *container = [[[NSView alloc] initWithFrame:NSMakeRect(0,0,width,height)] autorelease];
                for (NSView *v in accessories) {
                    height -= NSHeight(v.frame);
                    [v setFrameOrigin:NSMakePoint(0,height)];
                    [container addSubview:v];
                    height -= 8;
                }
                alert.accessoryView = container;
            }
            NSString *ok = leeString(action);
            if (!ok.length) ok = english ? @"OK" : @"确定";
            NSButton *confirm = [alert addButtonWithTitle:ok];
            if (!notice) {
                NSButton *cancel = [alert addButtonWithTitle:english ? @"Cancel" : @"取消"];
                if (wantsInput) cancel.keyEquivalent = @"\e";
                else {
                    confirm.keyEquivalent = @"";
                    cancel.keyEquivalent = @"\r";
                }
            }
            if (input) alert.window.initialFirstResponder = input;
            result = [alert runModal] == NSAlertFirstButtonReturn ? 1 : 0;
            if (result && input) {
                *value = strdup(input.stringValue.UTF8String ?: "");
                if (!*value) result = -1;
            }
            if (input) input.stringValue = @"";
        }
    });
    return result;
}
void leeShutdownProgress(const char *status) {
    @autoreleasepool {
        NSString *message = leeString(status);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (host.stopping) host.statusText.stringValue = message;
        });
    }
}
void leeEndShutdown(const char *message) {
    @autoreleasepool {
        NSString *failure = message ? leeString(message) : nil;
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!failure) {[host finish:0];return;}
            if (host.smoke) { [host finish:18]; return; }
            host.stopping = NO;
            [host.progress removeFromSuperview];
            host.progress = nil;
            host.statusText = nil;
            host.web.hidden = !host.ready;
            [host focus:nil];
            if (failure.length) showNotice(label(@"未能安全退出", @"Could not exit safely"), failure);
        });
    }
}
