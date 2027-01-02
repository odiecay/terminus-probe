import SwiftUI
import UIKit

@main
struct TerminusApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}

struct ContentView: View {
    @State private var running = false
    @State private var status = "READY"
    @State private var report = ""
    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            VStack(spacing: 14) {
                Text("Terminus Probe").font(.system(size: 26, weight: .bold, design: .monospaced))
                Text("Kernel R/W + AGX/SPTM UAT probe").font(.system(size: 12, design: .monospaced))
                Text(status).font(.system(size: 13, design: .monospaced))
                runButton("KRW POC") { run(remoteCall: false) }
                runButton("REMOTECALL") { run(remoteCall: true) }
                runButton("PROBE") { runProbe(mode: "metal") }
                ScrollView {
                    Text(report)
                        .font(.system(size: 10, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .foregroundStyle(Color.white)
            .padding(20)
        }
        .preferredColorScheme(.dark)
        .onAppear {
            UIApplication.shared.isIdleTimerDisabled = true
            if automatic("--krw-only") { run(remoteCall: false) }
            else if automatic("--auto-run") { run(remoteCall: true) }
            else if automatic("--probe-sptm") { runProbe(mode: "sptm") }
            else if automatic("--probe-metal") { runProbe(mode: "metal") }
            else if automatic("--probe-churn") { runProbe(mode: "churn") }
            else if automatic("--probe-ctxid") { runProbe(mode: "ctxid") }
            else if automatic("--probe-death") { runProbe(mode: "death") }
            else if automatic("--probe-reset") { runProbe(mode: "reset") }
            else if automatic("--probe-idle") { runProbe(mode: "idle") }
            else if automatic("--probe-writeh") { runProbe(mode: "writeh") }
            else if automatic("--probe-slots") { runProbe(mode: "slots") }
            else if automatic("--probe-watch") { runProbe(mode: "watch") }
            else if automatic("--probe-sleepwatch") { runProbe(mode: "sleepwatch") }
            else if automatic("--probe-stale") { runProbe(mode: "stale") }
            else if automatic("--probe-race") { runProbe(mode: "race") }
            else if automatic("--probe-reuse") { runProbe(mode: "reuse") }
            else if automatic("--probe-reclaim") { runProbe(mode: "reclaim") }
            else if automatic("--probe-pte") { runProbe(mode: "pte") }
            else if automatic("--probe-nocopy") { runProbe(mode: "nocopy") }
            else if automatic("--probe-nocopy2") { runProbe(mode: "nocopy2") }
            else if automatic("--probe-root") { runProbe(mode: "root") }
            else if automatic("--probe-sbx") { runProbe(mode: "sbx") }
            else if automatic("--probe-reads") { runProbe(mode: "reads") }
            else if automatic("--probe") { runProbe(mode: "full") }
        }
    }
    private func automatic(_ argument: String) -> Bool { CommandLine.arguments.contains(argument) }
    private func runButton(_ title: String, action: @escaping () -> Void) -> some View {
        Button(title, action: action)
            .font(.system(size: 14, weight: .semibold, design: .monospaced))
            .foregroundStyle(Color.black)
            .frame(maxWidth: .infinity, minHeight: 40)
            .background(Color.white)
            .disabled(running)
            .opacity(running ? 0.55 : 1)
    }
    private func runProbe(mode: String) {
        guard !running else { return }
        running = true
        status = "RUNNING PROBE (\(mode))"
        report = "starting probe (\(mode))..."
        UIApplication.shared.isIdleTimerDisabled = true
        ProbeRun(mode) { success, text in
            DispatchQueue.main.async {
                running = false
                status = success ? "PROBE COMPLETE (\(mode))" : "PROBE FAILED (\(mode))"
                report = text
                UIApplication.shared.isIdleTimerDisabled = false
                if success && mode == "death" {
                    // KRW is already deinitialized by ProbeRun; exit cleanly so the kernel tears down our task.
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { exit(0) }
                }
            }
        }
    }
    private func run(remoteCall: Bool) {
        guard !running else { return }
        running = true
        status = remoteCall ? "RUNNING REMOTECALL" : "STARTING KRW"
        UIApplication.shared.isIdleTimerDisabled = true
        DemoRun(remoteCall) { success in
            DispatchQueue.main.async {
                running = false
                status = success ? (remoteCall ? "REMOTECALL COMPLETE" : "KRW PASS") : "FAILED"
                UIApplication.shared.isIdleTimerDisabled = false
                let automaticRun = automatic("--auto-run") || automatic("--krw-only")
                if !success { if automaticRun { exit(1) }; return }
                if !remoteCall { if automatic("--krw-only") { exit(0) }; return }
                // The overlay belongs to SpringBoard, so it remains after this app exits.
                DispatchQueue.main.asyncAfter(deadline: .now() + 1) {
                    UIApplication.shared.perform(NSSelectorFromString("suspend"))
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { exit(0) }
                }
            }
        }
    }
}
