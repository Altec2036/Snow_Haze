import Foundation

final class JailbreakEngine: ObservableObject {
    @Published var phase: RunPhase = .idle
    @Published var progress: Double = 0
    @Published var stepIndex: Int = 0
    @Published var stepTitle: String = ""
    @Published var deviceInfo: String = ""

    static let stepNames = ["Detect", "Prepare", "Exploit", "Discover", "Seal"]

    func run() {
        guard phase == .idle || phase == .error else { return }
        phase = .processing
        progress = 0
        stepIndex = 0
        LogCapture.shared.clear()

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.executeSteps()
        }
    }

    func reset() {
        phase = .idle
        progress = 0
        stepIndex = 0
        stepTitle = ""
    }

    // MARK: - Steps (runs on background queue)

    private func executeSteps() {
        setStep(0, "Detect", 0.05)
        var info = [CChar](repeating: 0, count: 256)
        let ok = snow_check_device(&info, Int32(info.count))
        let hw = String(cString: info)
        DispatchQueue.main.async { [weak self] in self?.deviceInfo = hw }
        guard ok else { return fail("Unsupported device: \(hw)") }
        setStep(0, "Detect", 0.15)

        setStep(1, "Prepare", 0.2)

        setStep(2, "Exploit", 0.3)
        let er = snow_run_exploit()
        guard er == 0 else {
            if er == -99 {
                return fail("Exploit already ran — reboot to retry")
            }
            return fail("Exploit failed (code \(er))")
        }
        setStep(2, "Exploit", 0.55)

        setStep(3, "Discover", 0.6)
        let pr = snow_run_sptm_probe()
        setStep(3, "Discover", 0.88)

        setStep(4, "Seal", 0.92)
        guard pr == 0 else { return fail("SPTM probe failed (code \(pr))") }

        DispatchQueue.main.async { [weak self] in
            self?.progress = 1.0
            self?.phase = .done
        }
    }

    private func setStep(_ idx: Int, _ title: String, _ prog: Double) {
        DispatchQueue.main.async { [weak self] in
            self?.stepIndex = idx
            self?.stepTitle = title
            self?.progress = prog
        }
    }

    private func fail(_ msg: String) {
        LogCapture.shared.append("[FAIL] \(msg)")
        DispatchQueue.main.async { [weak self] in
            self?.phase = .error
        }
    }
}
